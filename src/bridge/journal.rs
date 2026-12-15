use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::api::{Error, Result};

use super::{
    adapters::{AttachSpec, LocalCommandStatus, McpAccess, Source},
    approvals::ApprovalOutcome,
    config::{AgentConfig, ProfileMode},
    delivery::Deliveries,
    terminal::{ProcessIdentity, SocketIdentity, TerminalTarget, owner_uid},
};

pub const VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct JournalContext {
    pub origin: String,
    pub profile: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Binding {
    pub device_id: String,
    pub agent_id: String,
    pub generation: u64,
    pub chat_id: String,
    pub session_id: String,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ownership {
    Managed,
    External,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Starting,
    Ready,
    Stopping,
    Stopped,
    Disconnected,
    Revoked,
    ReconnectRequired,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ControlIdentity {
    pub socket: SocketIdentity,
    pub process: ProcessIdentity,
    pub instance: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStage {
    Sending,
    Accepted,
    OutcomeUnknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingCommand {
    pub id: String,
    pub turn_id: String,
    pub stage: CommandStage,
    pub harness_turn_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedOutcome {
    Accepted,
    Completed,
    Busy,
    OutcomeUnknown,
    Disconnected,
    Revoked,
    ContinueInTerminal,
    Stopped,
    StopFailed {
        reason: String,
    },
    ApprovalResolved {
        turn_id: String,
        request_id: String,
        request_fingerprint: String,
        status: ApprovalOutcome,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingApproval {
    pub request_id: String,
    #[serde(default)]
    pub request_fingerprint: String,
    pub turn_id: String,
    pub revision: u64,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub decision_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TurnPreview {
    pub turn_id: String,
    pub index: u64,
    pub text: String,
    pub local_command: Option<LocalCommandStatus>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionRecord {
    pub version: u16,
    pub context: JournalContext,
    pub binding: Binding,
    pub owner: Ownership,
    pub agent: AgentConfig,
    pub attachment: Option<AttachSpec>,
    #[serde(default)]
    pub offer_id: Option<String>,
    #[serde(default)]
    pub resume_thread: Option<String>,
    pub stage: Stage,
    #[serde(default)]
    pub starting_worker: Option<ProcessIdentity>,
    pub control: Option<ControlIdentity>,
    pub authorization: Option<String>,
    pub source: Option<Source>,
    pub terminal: Option<TerminalTarget>,
    pub last_confirmed_position: u64,
    #[serde(default)]
    pub last_emitted_position: u64,
    #[serde(default)]
    pub last_offered_position: u64,
    #[serde(default)]
    pub deliveries: Deliveries,
    #[serde(skip)]
    pub local_path: Option<PathBuf>,
    pub pending: Option<PendingCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<TurnPreview>,
    pub pending_approval: Option<PendingApproval>,
    #[serde(default)]
    pub stop_command_id: Option<String>,
    pub completed_command_ids: Vec<String>,
    #[serde(default)]
    pub command_outcomes: BTreeMap<String, RecordedOutcome>,
    pub reason: Option<String>,
}

impl SessionRecord {
    pub fn has_live_processes(&self) -> bool {
        self.starting_worker
            .as_ref()
            .is_some_and(ProcessIdentity::is_live)
            || self
                .control
                .as_ref()
                .is_some_and(|control| control.process.is_live())
            || self
                .source
                .as_ref()
                .is_some_and(|source| source.process.is_live())
            || self.terminal.as_ref().is_some_and(TerminalTarget::is_live)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let mut record: Self = read_optional(path)?.ok_or_else(|| {
            Error::new(
                5,
                "session_not_found",
                "The local session record is missing.",
            )
        })?;
        if record.version != VERSION {
            return Err(Error::new(
                6,
                "local_version",
                "The local session format is incompatible.",
            ));
        }
        record.local_path = Some(path.to_owned());
        Ok(record)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        save(path, self)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Offer {
    pub id: String,
    pub context: JournalContext,
    #[serde(default)]
    pub device_id: Option<String>,
    pub agent_id: String,
    pub profile_revision: u64,
    pub expires_at: u64,
    pub source: AttachSpec,
}

impl Offer {
    pub fn code(&self) -> &str {
        self.id.get(..8).unwrap_or(&self.id)
    }

    pub fn mcp_access(&self) -> Option<McpAccess> {
        (self.source.agent.mode == ProfileMode::Custom).then(|| {
            self.source
                .source
                .profile
                .as_ref()
                .and_then(|profile| profile.mcp)
                .unwrap_or(McpAccess::Unknown)
        })
    }
}

pub fn random_id() -> Result<String> {
    random_token::<16>()
}

pub fn random_token<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::local("Could not get local randomness."))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn valid_id(id: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(id)
        .is_ok_and(|bytes| bytes.len() == 16)
}

pub fn private_dir(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(Error::local(
                "Could not create the private bridge directory.",
            ));
        }
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| Error::local("Could not inspect the private bridge directory."))?;
    if !metadata.is_dir() || metadata.uid() != owner_uid() || metadata.mode() & 0o077 != 0 {
        return Err(Error::local(
            "The bridge directory must be owned by the current user and private.",
        ));
    }
    Ok(())
}

pub fn lock(path: &Path) -> Result<File> {
    let file = lock_file(path)?;
    file.lock()
        .map_err(|_| Error::local("Could not lock bridge state."))?;
    Ok(file)
}

pub fn try_lock(path: &Path) -> Result<File> {
    let file = lock_file(path)?;
    file.try_lock()
        .map_err(|_| Error::local("Bridge state is locked."))?;
    Ok(file)
}

fn lock_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::local("Could not open the private bridge lock."))?;
    checked_file(&file)?;
    Ok(file)
}

pub fn read_optional<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::local("Could not read private bridge state.")),
    };
    checked_file(&file)?;
    serde_json::from_reader(BufReader::new(file))
        .map(Some)
        .map_err(|_| Error::local("Private bridge state has an invalid format."))
}

fn checked_file(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| Error::local("Could not inspect bridge state."))?;
    if !metadata.is_file() || metadata.uid() != owner_uid() || metadata.mode() & 0o077 != 0 {
        return Err(Error::local(
            "Bridge state must be owned by the current user and private.",
        ));
    }
    Ok(())
}

pub fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::local("No bridge directory was selected."))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| Error::local("Could not prepare private bridge state."))?;
    {
        let mut buffered = BufWriter::new(file.as_file_mut());
        serde_json::to_writer(&mut buffered, value)
            .map_err(|_| Error::local("Could not encode bridge state."))?;
        buffered
            .flush()
            .map_err(|_| Error::local("Could not flush bridge state."))?;
    }
    file.as_file()
        .sync_all()
        .map_err(|_| Error::local("Could not flush bridge state."))?;
    file.persist(path)
        .map_err(|_| Error::local("Could not save bridge state."))?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::local("Could not flush the bridge directory."))?;
    Ok(())
}

pub fn entries(path: &Path) -> Result<Vec<PathBuf>> {
    let files = match fs::read_dir(path) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Error::local("Could not list private bridge state.")),
    };
    files
        .map(|entry| {
            entry
                .map(|entry| entry.path())
                .map_err(|_| Error::local("Could not list private bridge state."))
        })
        .collect()
}
