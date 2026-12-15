//! Keep chat output provenance local and stream bytes independently of MCP.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::blocking::{Body, Client};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::{journal, terminal::owner_uid};
use crate::api::{Error, Result};

pub(super) const MAX_TRANSFER: u64 = 100 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TurnKey {
    pub chat: String,
    pub session: String,
    pub generation: String,
    pub revision: String,
    pub turn: String,
}

impl TurnKey {
    fn same_authority(&self, other: &Self) -> bool {
        self.chat == other.chat
            && self.session == other.session
            && self.generation == other.generation
            && self.revision == other.revision
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct OutputRef {
    id: String,
    sha256: String,
    bytes: u64,
    format: String,
}

#[derive(Serialize, Deserialize)]
struct Allocation {
    key: TurnKey,
    file: PathBuf,
    dev: u64,
    ino: u64,
    format: String,
}

#[derive(Serialize, Deserialize)]
struct Output {
    key: TurnKey,
    manifest: OutputRef,
    uploaded: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct Records {
    allocations: BTreeMap<String, Allocation>,
    outputs: BTreeMap<String, Output>,
    latest: BTreeMap<String, String>,
}

pub(super) struct OutputRegistry {
    root: PathBuf,
    records: Records,
}

impl OutputRegistry {
    pub fn open(root: &Path) -> Result<Self> {
        let root = root.join("outputs");
        journal::private_dir(&root)?;
        let records = journal::read_optional(&root.join("registry.json"))?.unwrap_or_default();
        Ok(Self { root, records })
    }

    pub fn allocate(&mut self, turn: &TurnKey, workspace: &Path, format: &str) -> Result<Value> {
        let extension = match format {
            "csv" => "csv",
            "jsonl" => "jsonl",
            "parquet" => "parquet",
            _ => return Err(invalid_output()),
        };
        let dir = workspace.join(".irich-outputs");
        journal::private_dir(&dir)?;
        let id = journal::random_id()?;
        let path = dir.join(format!("{id}.{extension}"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| invalid_output())?;
        let stat = file.metadata().map_err(|_| invalid_output())?;
        self.records.allocations.insert(
            id.clone(),
            Allocation {
                key: turn.clone(),
                file: path.clone(),
                ino: stat.ino(),
                dev: stat.dev(),
                format: format.to_owned(),
            },
        );
        self.save()?;
        Ok(json!({"allocation_id":id,"path":path}))
    }

    pub fn register_allocated(&mut self, turn: &TurnKey, allocation: &str) -> Result<OutputRef> {
        let path = self
            .records
            .allocations
            .get(allocation)
            .filter(|entry| entry.key == *turn)
            .ok_or_else(invalid_output)?
            .file
            .clone();
        self.register(turn, &path)
    }

    pub fn register(&mut self, turn: &TurnKey, file: &Path) -> Result<OutputRef> {
        let (allocation, entry) = self
            .records
            .allocations
            .iter()
            .find(|(_, entry)| entry.key == *turn && entry.file == file)
            .ok_or_else(invalid_output)?;
        let mut original = open_file(file)?;
        let stat = original.metadata().map_err(|_| invalid_output())?;
        if entry.dev != stat.dev()
            || entry.ino != stat.ino()
            || stat.nlink() != 1
            || stat.len() == 0
            || stat.len() > MAX_TRANSFER
        {
            return Err(invalid_output());
        }
        let allocation = allocation.clone();
        let id = journal::random_id()?;
        let mut copy = tempfile::NamedTempFile::new_in(&self.root).map_err(|_| invalid_output())?;
        let bytes = io::copy(
            &mut (&mut original).take(MAX_TRANSFER + 1),
            copy.as_file_mut(),
        )
        .map_err(|_| invalid_output())?;
        let end = original.metadata().map_err(|_| invalid_output())?;
        if bytes != stat.len()
            || end.len() != stat.len()
            || end.mtime() != stat.mtime()
            || end.mtime_nsec() != stat.mtime_nsec()
            || end.ctime() != stat.ctime()
            || end.ctime_nsec() != stat.ctime_nsec()
        {
            return Err(invalid_output());
        }
        let sha256 = digest(copy.as_file_mut(), bytes)?;
        copy.as_file().sync_all().map_err(|_| invalid_output())?;
        copy.persist_noclobber(self.root.join(&id))
            .map_err(|_| invalid_output())?;
        let manifest = OutputRef {
            id: id.clone(),
            sha256,
            bytes,
            format: entry.format.clone(),
        };
        self.records.outputs.insert(
            id.clone(),
            Output {
                key: turn.clone(),
                manifest: manifest.clone(),
                uploaded: false,
            },
        );
        self.records.latest.insert(turn.session.clone(), id);
        self.records.allocations.remove(&allocation);
        self.save()?;
        Ok(manifest)
    }

    // The nominal result ID never grants access. The current request must be
    // from the exact same chat, session, generation and permission revision.
    pub fn open_verified(&self, turn: &TurnKey, output: &OutputRef) -> Result<File> {
        let current = self
            .records
            .outputs
            .get(&output.id)
            .filter(|entry| {
                entry.key.same_authority(turn)
                    && entry.manifest.sha256 == output.sha256
                    && entry.manifest.bytes == output.bytes
                    && entry.manifest.format == output.format
            })
            .ok_or_else(invalid_output)?;
        let source = open_file(&self.root.join(&current.manifest.id))?;
        // Stream an unnamed snapshot. The registered path cannot be changed
        // between verification and consumption of the HTTP body.
        let mut snapshot = tempfile::tempfile_in(&self.root).map_err(|_| invalid_output())?;
        let bytes = io::copy(&mut source.take(output.bytes + 1), &mut snapshot)
            .map_err(|_| invalid_output())?;
        if bytes != output.bytes || digest(&mut snapshot, output.bytes)? != output.sha256 {
            return Err(invalid_output());
        }
        Ok(snapshot)
    }

    pub fn authorize_upload(
        &self,
        turn: &TurnKey,
        have_consent: bool,
        result_id: Option<&str>,
    ) -> Result<(OutputRef, File)> {
        if !have_consent {
            return Err(invalid_output());
        }
        let id = self
            .records
            .latest
            .get(&turn.session)
            .ok_or_else(invalid_output)?;
        if result_id.is_some_and(|value| id != value) {
            return Err(invalid_output());
        }
        let output = self
            .records
            .outputs
            .get(id)
            .filter(|entry| !entry.uploaded)
            .ok_or_else(invalid_output)?
            .manifest
            .clone();
        let file = self.open_verified(turn, &output)?;
        Ok((output, file))
    }

    pub fn start_upload(&mut self, output: &OutputRef) -> Result<()> {
        let entry = self
            .records
            .outputs
            .get_mut(&output.id)
            .filter(|entry| {
                !entry.uploaded
                    && entry.manifest.sha256 == output.sha256
                    && entry.manifest.bytes == output.bytes
                    && entry.manifest.format == output.format
            })
            .ok_or_else(invalid_output)?;
        // An HTTP reply can be lost. Burn the result before admitting its
        // HTTP attempt, after the correctly addressed permit was accepted.
        entry.uploaded = true;
        self.save()
    }

    pub fn provenance_for(&self, output: &OutputRef) -> Option<Vec<Value>> {
        let key = &self.records.outputs.get(&output.id)?.key;
        if !journal::valid_id(&key.turn) || !journal::valid_id(&key.session) {
            return None;
        }
        journal::read_optional(
            &self
                .root
                .parent()?
                .join("export-evidence")
                .join(super::delivery::command_key(&key.session, &key.turn)),
        )
        .ok()
        .flatten()
    }

    fn save(&self) -> Result<()> {
        journal::save(&self.root.join("registry.json"), &self.records)
    }
}

impl OutputRef {
    pub fn same_result(&self, other: &Self) -> bool {
        self.id == other.id
    }
    pub fn metadata(&self) -> Value {
        json!({"result_id":self.id,"bytes":self.bytes.to_string(),"sha256":self.sha256,"format":self.format})
    }
}

fn open_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid_output())?;
    let stat = file.metadata().map_err(|_| invalid_output())?;
    if !stat.is_file() || stat.uid() != owner_uid() || stat.mode() & 0o077 != 0 {
        return Err(invalid_output());
    }
    Ok(file)
}

fn digest(file: &mut File, bytes: u64) -> Result<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| invalid_output())?;
    let mut hash = Sha256::new();
    let size = io::copy(&mut file.take(bytes + 1), &mut hash).map_err(|_| invalid_output())?;
    if size != bytes {
        return Err(invalid_output());
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| invalid_output())?;
    Ok(URL_SAFE_NO_PAD.encode(hash.finalize()))
}

#[derive(Deserialize)]
pub(super) struct Permit {
    pub direction: String,
    permit: String,
    expires_in_seconds: u32,
    max_bytes: String,
}

impl Permit {
    fn limit(&self) -> Result<u64> {
        if self.expires_in_seconds == 0
            || self.permit.len() != 43
            || URL_SAFE_NO_PAD.decode(&self.permit).is_err()
        {
            return Err(invalid_output());
        }
        self.max_bytes
            .parse()
            .ok()
            .filter(|limit| *limit > 0 && *limit <= MAX_TRANSFER)
            .ok_or_else(invalid_output)
    }

    pub fn check_upload(&self, output: &OutputRef) -> Result<()> {
        if self.direction != "upload" || output.bytes > self.limit()? {
            return Err(invalid_output());
        }
        Ok(())
    }

    pub fn upload(
        self,
        client: &Client,
        endpoint: Url,
        device_secret: &str,
        output: OutputRef,
        file: File,
    ) -> Result<Value> {
        self.check_upload(&output)?;
        let reply = client
            .post(endpoint)
            .bearer_auth(device_secret)
            .header("X-Irich-Transfer", self.permit)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::sized(file, output.bytes))
            .send()
            .map_err(|_| unknown())?;
        if reply.status() != reqwest::StatusCode::CREATED {
            return Err(unknown());
        }
        let value = crate::api::read_response(reply).map_err(|_| unknown())?;
        Ok(json!({ "dataset":value }))
    }

    pub fn download(
        self,
        client: &Client,
        endpoint: Url,
        device_secret: &str,
        workspace: &Path,
    ) -> Result<Value> {
        if self.direction != "download" {
            return Err(invalid_output());
        }
        let limit = self.limit()?;
        let (mut reply, expected, extension) = {
            let reply = client
                .get(endpoint)
                .bearer_auth(device_secret)
                .header("X-Irich-Transfer", self.permit)
                .send()
                .map_err(|_| unknown())?;
            if !reply.status().is_success() || reply.content_length().is_some_and(|n| n > limit) {
                return Err(unknown());
            }
            let extent = reply
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next());
            let extension = match extent {
                Some("text/csv") => "csv",
                Some("application/x-ndjson") => "jsonl",
                Some("application/vnd.apache.parquet") => "parquet",
                _ => return Err(unknown()),
            };
            let length = reply.content_length();
            (reply.take(limit + 1), length, extension)
        };
        let dir = workspace.join(".irich-inputs");
        journal::private_dir(&dir)?;
        let mut file = tempfile::NamedTempFile::new_in(&dir).map_err(|_| invalid_output())?;
        let bytes = io::copy(&mut reply, file.as_file_mut()).map_err(|_| unknown())?;
        if bytes > limit || expected.is_some_and(|n| n != bytes) {
            return Err(unknown());
        }
        file.as_file().sync_all().map_err(|_| invalid_output())?;
        let path = dir.join(format!("download-{}.{extension}", journal::random_id()?));
        file.persist_noclobber(&path)
            .map_err(|_| invalid_output())?;
        Ok(json!({"path":path,"bytes":bytes.to_string()}))
    }
}

fn invalid_output() -> Error {
    Error::new(
        4,
        "output_unavailable",
        "The file is unavailable for this calculation or the owner did not request upload.",
    )
}

fn unknown() -> Error {
    Error::new(
        6,
        "outcome_unknown",
        "The file transfer did not return a receipt.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn turn() -> TurnKey {
        TurnKey {
            chat: "c".into(),
            session: "s".into(),
            generation: "1".into(),
            revision: "1".into(),
            turn: "first".into(),
        }
    }

    #[test]
    fn an_upload_needs_a_registered_output_and_a_same_chat_owner_request() {
        let root = tempfile::tempdir().unwrap();
        let mut registry = OutputRegistry::open(root.path()).unwrap();
        let turn = turn();
        let sample = registry.allocate(&turn, root.path(), "csv").unwrap();
        let path = Path::new(sample["path"].as_str().unwrap());
        fs::write(path, b"asset,weight\nSOL,10\n").unwrap();
        let output = registry
            .register_allocated(&turn, sample["allocation_id"].as_str().unwrap())
            .unwrap();
        let other_chat = TurnKey {
            chat: "other".into(),
            ..turn.clone()
        };
        assert!(registry.open_verified(&other_chat, &output).is_err());
        assert!(
            registry
                .authorize_upload(&turn, false, Some(&output.id))
                .is_err()
        );

        let follow_up = TurnKey {
            turn: "next".into(),
            ..turn
        };
        // A known preflight rejection must leave the verified output usable.
        registry
            .authorize_upload(&follow_up, true, Some(&output.id))
            .unwrap();
        let (authorized, file) = registry
            .authorize_upload(&follow_up, true, Some(&output.id))
            .unwrap();
        registry.start_upload(&authorized).unwrap();
        assert!(
            registry
                .authorize_upload(&follow_up, true, Some(&authorized.id))
                .is_err()
        );

        let mut server = mockito::Server::new();
        let upload = server
            .mock("POST", "/api/connected/transfers")
            .match_header("Authorization", "Bearer test-only")
            .match_header(
                "X-Irich-Transfer",
                "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio",
            )
            .match_body("asset,weight\nSOL,10\n")
            .with_status(201)
            .with_body("{\"id\":\"dataset\",\"version\":1}")
            .expect(1)
            .create();
        let permit = Permit {
            direction: "upload".into(),
            permit: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio".into(),
            expires_in_seconds: 120,
            max_bytes: "1024".into(),
        };
        let reply = permit
            .upload(
                &crate::api::http_client(None).unwrap(),
                Url::parse(&format!("{}/api/connected/transfers", server.url())).unwrap(),
                "test-only",
                authorized,
                file,
            )
            .unwrap();
        assert_eq!(reply["dataset"]["version"], 1);
        upload.assert();
    }

    #[test]
    fn refuses_preexisting_files_and_output_substitution() {
        let root = tempfile::tempdir().unwrap();
        let mut registry = OutputRegistry::open(root.path()).unwrap();
        let turn = turn();
        let sample = registry.allocate(&turn, root.path(), "csv").unwrap();
        let path = Path::new(sample["path"].as_str().unwrap());
        let replacement = root.path().join("private.csv");
        fs::write(&replacement, b"private,test\n").unwrap();
        assert!(registry.register(&turn, &replacement).is_err());
        fs::rename(&replacement, path).unwrap();
        assert!(
            registry
                .register_allocated(&turn, sample["allocation_id"].as_str().unwrap())
                .is_err()
        );

        let sample = registry.allocate(&turn, root.path(), "csv").unwrap();
        fs::write(sample["path"].as_str().unwrap(), b"genuine,test\n").unwrap();
        let output = registry
            .register_allocated(&turn, sample["allocation_id"].as_str().unwrap())
            .unwrap();
        fs::write(registry.root.join(&output.id), b"changed,test\n").unwrap();
        assert!(registry.open_verified(&turn, &output).is_err());
    }
}
