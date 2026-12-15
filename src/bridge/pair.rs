use std::{
    fs,
    io::{self, BufRead, IsTerminal, Write},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring::v1::{Entry, Error as KeyringError};
use reqwest::{StatusCode, blocking::Client};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{config::StateDir, journal};
use crate::{
    api::{Error, Result},
    auth::Profile,
    check_interrupt,
};

pub(super) const MAJOR: u16 = 1;
pub(super) const MINOR: u16 = 0;

#[derive(Clone, Copy, clap::ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Storage {
    Keyring,
    #[cfg(target_os = "linux")]
    File,
    #[cfg(debug_assertions)]
    #[value(skip)]
    TestFixture,
}

// Deliberately not Debug, Display or Serialize. Only the bridge uses the secret.
pub(super) struct DeviceIdentity {
    pub id: String,
    pub secret: String,
}

#[derive(Deserialize, Serialize)]
struct SavedDevice {
    id: String,
    account: String,
    storage: Storage,
}

pub(super) struct Credentials<'a> {
    state: &'a StateDir,
    profile: &'a Profile,
    #[cfg(debug_assertions)]
    fixture: bool,
}

impl<'a> Credentials<'a> {
    pub fn new(state: &'a StateDir, profile: &'a Profile) -> Result<Self> {
        Ok(Self {
            state,
            profile,
            #[cfg(debug_assertions)]
            fixture: fixture_enabled(profile)?,
        })
    }

    pub fn display(&self) -> Result<Value> {
        Ok(self
            .saved()?
            .map(|device| {
                json!({
                    "device_id":device.id, "account":device.account, "storage":device.storage
                })
            })
            .unwrap_or(Value::Null))
    }

    pub fn device_id(&self) -> Result<Option<String>> {
        Ok(self.saved()?.map(|device| device.id))
    }

    pub fn save(&self, identity: &DeviceIdentity, account: String, storage: Storage) -> Result<()> {
        #[cfg(debug_assertions)]
        let storage = if self.fixture {
            Storage::TestFixture
        } else {
            storage
        };
        let saved = SavedDevice {
            id: identity.id.clone(),
            account,
            storage,
        };
        match storage {
            Storage::Keyring => self
                .entry()?
                .set_password(&identity.secret)
                .map_err(|_| credential_error())?,
            #[cfg(target_os = "linux")]
            Storage::File => {
                journal::save(&self.state.root.join("device.secret"), &identity.secret)?
            }
            #[cfg(debug_assertions)]
            Storage::TestFixture => journal::save(&self.fixture_path(), &identity.secret)?,
        }
        journal::save(&self.state.root.join("device.json"), &saved)
    }

    pub fn load(&self) -> Result<DeviceIdentity> {
        let saved = self.saved()?.ok_or_else(|| {
            Error::new(
                3,
                "pairing_required",
                "Run irich bridge pair for this profile and origin.",
            )
        })?;
        let secret: String = match saved.storage {
            Storage::Keyring => self
                .entry()?
                .get_password()
                .map_err(|_| credential_error())?,
            #[cfg(target_os = "linux")]
            Storage::File => journal::read_optional(&self.state.root.join("device.secret"))?
                .ok_or_else(credential_error)?,
            #[cfg(debug_assertions)]
            Storage::TestFixture => {
                journal::read_optional(&self.fixture_path())?.ok_or_else(credential_error)?
            }
        };
        if !secret_valid(&secret) || !journal::valid_id(&saved.id) {
            return Err(credential_error());
        }
        Ok(DeviceIdentity {
            id: saved.id,
            secret,
        })
    }

    pub fn clear(&self) -> Result<()> {
        let Some(saved) = self.saved()? else {
            return Ok(());
        };
        match saved.storage {
            Storage::Keyring => match self.entry()?.delete_credential() {
                Ok(()) | Err(KeyringError::NoEntry) => {}
                Err(_) => return Err(credential_error()),
            },
            #[cfg(target_os = "linux")]
            Storage::File => remove(&self.state.root.join("device.secret"))?,
            #[cfg(debug_assertions)]
            Storage::TestFixture => remove(&self.fixture_path())?,
        }
        remove(&self.state.root.join("device.json"))
    }

    fn saved(&self) -> Result<Option<SavedDevice>> {
        let saved: Option<SavedDevice> =
            journal::read_optional(&self.state.root.join("device.json"))?;
        #[cfg(debug_assertions)]
        if let Some(device) = &saved
            && self.fixture != matches!(device.storage, Storage::TestFixture)
        {
            return Err(credential_error());
        }
        Ok(saved)
    }

    fn entry(&self) -> Result<Entry> {
        let (_, _, key) = self.profile.bridge_location();
        Entry::new("rich.i.cli.connected-device", &key).map_err(|_| credential_error())
    }

    #[cfg(debug_assertions)]
    fn fixture_path(&self) -> std::path::PathBuf {
        self.state.root.join("connected-test-device.secret")
    }
}

#[cfg(debug_assertions)]
pub(super) fn fixture_enabled(profile: &Profile) -> Result<bool> {
    let Some(opt_in) = std::env::var_os("IRICH_CONNECTED_TEST_VAULT") else {
        return Ok(false);
    };
    let (_, name, _) = profile.bridge_location();
    if opt_in == "1"
        && name
            .strip_prefix("connected-test-")
            .is_some_and(|suffix| !suffix.is_empty())
        && profile.origin.scheme() == "https"
        && profile.origin.host_str() == Some("localhost")
        && std::env::var_os("IRICH_CONFIG_DIR")
            .is_some_and(|dir| std::path::Path::new(&dir).is_absolute())
    {
        Ok(true)
    } else {
        Err(credential_error())
    }
}

fn remove(path: &std::path::Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(credential_error()),
    }
}

fn credential_error() -> Error {
    Error::new(
        3,
        "credential_store_unavailable",
        "The connected-device credential store is unavailable.",
    )
}

#[derive(Deserialize)]
struct PairStart {
    major: u16,
    minor: u16,
    code: String,
    pairing_secret: String,
    verification_uri: String,
    expires_in_seconds: u64,
    poll_interval_seconds: u64,
}

#[derive(Deserialize)]
struct Account {
    id: String,
    label: String,
}

#[derive(Deserialize)]
struct Device {
    name: String,
    os: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum PairPoll {
    Pending,
    Approved { account: Account, device: Device },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum PairConfirm {
    Declined,
    Paired {
        device_id: String,
        device_secret: String,
    },
}

pub(super) fn pair(
    client: &Client,
    profile: &Profile,
    label: &str,
    expected_account: Option<&str>,
) -> Result<(DeviceIdentity, String)> {
    if !safe_text(label, 80) {
        return Err(Error::usage("Enter a device label of up to 80 characters."));
    }
    if expected_account.is_none() && !io::stdin().is_terminal() {
        return Err(Error::usage(
            "Pair from an interactive terminal, or pass the exact approved account ID with --account.",
        ));
    }
    let os = std::env::consts::OS;
    let version = env!("CARGO_PKG_VERSION");
    let start: PairStart = post(
        client,
        profile,
        "start",
        &json!({
            "major":MAJOR, "minor":MINOR, "name":label, "os":os, "version":version
        }),
    )?;
    if start.major != MAJOR || start.minor != MINOR {
        return Err(Error::new(
            3,
            "upgrade_required",
            "The server uses an unsupported Connected Agents protocol.",
        ));
    }
    if start.code.len() != 8
        || !start
            .code
            .bytes()
            .all(|byte| b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(&byte))
        || !secret_valid(&start.pairing_secret)
        || start.verification_uri != profile.endpoint(&["agents"]).as_str()
        || !(1..=600).contains(&start.expires_in_seconds)
        || !(1..=60).contains(&start.poll_interval_seconds)
    {
        return Err(Error::protocol(
            "The server returned invalid pairing details.",
        ));
    }
    eprintln!(
        "Open {} and enter {} within {} seconds.",
        start.verification_uri, start.code, start.expires_in_seconds
    );
    let deadline = Instant::now() + Duration::from_secs(start.expires_in_seconds);
    loop {
        let next = Instant::now() + Duration::from_secs(start.poll_interval_seconds);
        while Instant::now() < next {
            check_interrupt()?;
            if Instant::now() >= deadline {
                return Err(Error::new(
                    3,
                    "pair_unavailable",
                    "The pairing code expired.",
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
        match post(
            client,
            profile,
            "poll",
            &json!({"pairing_secret":start.pairing_secret}),
        )? {
            PairPoll::Pending => {}
            PairPoll::Approved { account, device } => {
                if !safe_text(&account.label, 128)
                    || !safe_text(&account.id, 128)
                    || device.name != label
                    || device.os != os
                    || device.version != version
                {
                    return Err(Error::protocol(
                        "The approved account or device details do not match.",
                    ));
                }
                eprintln!(
                    "Account {} ({}) approved {} ({} {}).",
                    account.label, account.id, device.name, os, version
                );
                let approve = if let Some(expected) = expected_account {
                    if account.id != expected {
                        return Err(Error::new(
                            3,
                            "account_mismatch",
                            "The approving account differs from the expected account.",
                        ));
                    }
                    true
                } else {
                    eprint!("Pair this account and device? [y/N] ");
                    io::stderr()
                        .flush()
                        .map_err(|_| Error::local("Could not display pairing confirmation."))?;
                    let mut answer = String::new();
                    io::stdin()
                        .lock()
                        .read_line(&mut answer)
                        .map_err(|_| Error::local("Could not read pairing confirmation."))?;
                    matches!(answer.trim(), "y" | "Y" | "yes" | "YES")
                };
                check_interrupt()?;
                let receipt: PairConfirm = post(
                    client,
                    profile,
                    "confirm",
                    &json!({
                        "pairing_secret": start.pairing_secret, "account_id":account.id,"approve":approve
                    }),
                )?;
                return match receipt {
                    PairConfirm::Paired {
                        device_id,
                        device_secret,
                    } if approve
                        && journal::valid_id(&device_id)
                        && secret_valid(&device_secret) =>
                    {
                        Ok((
                            DeviceIdentity {
                                id: device_id,
                                secret: device_secret,
                            },
                            account.label,
                        ))
                    }
                    PairConfirm::Declined if !approve => {
                        Err(Error::new(3, "pair_declined", "Pairing was declined."))
                    }
                    _ => Err(Error::protocol(
                        "The server returned an invalid pairing receipt.",
                    )),
                };
            }
        }
    }
}

fn post<T: DeserializeOwned>(
    client: &Client,
    profile: &Profile,
    action: &str,
    body: &Value,
) -> Result<T> {
    use std::io::Read;
    let response = client
        .post(profile.endpoint(&["api", "connected", "pair", action]))
        .json(body)
        .send()
        .map_err(|_| Error::new(8, "transport_error", "Could not reach the pairing service."))?;
    if !response.status().is_success() {
        return Err(match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => Error::new(
                3,
                "pair_unavailable",
                "Pairing is disabled or the code is unavailable.",
            ),
            StatusCode::TOO_MANY_REQUESTS => {
                Error::new(7, "rate_limited", "The pairing service is rate limited.")
            }
            _ => Error::new(
                8,
                "pair_rejected",
                "The server rejected the pairing request.",
            ),
        });
    }
    const MAX: u64 = 16 * 1024;
    let mut bytes = Vec::new();
    response
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::protocol("Could not read the pairing response."))?;
    if bytes.len() as u64 > MAX {
        return Err(Error::protocol(
            "The pairing response exceeded its size limit.",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::protocol("The pairing service returned an invalid response."))
}

fn secret_valid(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn safe_text(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= maximum
        && !value.chars().any(char::is_control)
}
