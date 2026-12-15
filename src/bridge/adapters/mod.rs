mod codex;

use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
};

use crate::api::{Error, Result};

use super::{
    config::{AgentConfig, Harness, ProfileMode},
    terminal::{ProcessIdentity, SocketIdentity, TerminalTarget},
};

#[derive(Debug, Default, Serialize)]
pub struct Capabilities {
    pub version: Option<String>,
    pub protocol: Option<String>,
    pub login: Option<bool>,
    pub terminal: bool,
    pub new: bool,
    pub attach_live: bool,
    pub resume_same: bool,
    pub correlate_turns: bool,
    pub interrupt: bool,
    pub approvals: bool,
    pub profiles: Vec<ProfileMode>,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EffectiveProfile {
    pub mode: ProfileMode,
    pub inherited: bool,
    pub sandbox: String,
    pub approval_policy: String,
    pub model: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Source {
    pub thread_id: String,
    pub socket: SocketIdentity,
    pub process: ProcessIdentity,
    pub profile: Option<EffectiveProfile>,
}

#[derive(Clone)]
pub struct LaunchSpec {
    pub agent: AgentConfig,
    pub runtime_dir: PathBuf,
    pub private_state: PathBuf,
    pub model: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AttachSpec {
    pub agent: AgentConfig,
    pub source: Source,
}

pub struct LiveSession {
    pub source: Source,
    pub terminal: Option<TerminalTarget>,
    pub commands: mpsc::SyncSender<AdapterCommand>,
    pub events: mpsc::Receiver<AdapterEvent>,
}

pub enum AdapterCommand {
    Send { command_id: String, text: String },
    Interrupt { turn_id: String },
    Stop,
    Disconnect,
}

pub enum AdapterEvent {
    Started {
        turn_id: String,
    },
    Finished {
        turn_id: String,
        text: String,
        status: TurnStatus,
    },
    Busy,
    OutcomeUnknown,
    ReconnectRequired {
        reason: Option<String>,
    },
    Stopped,
    StopFailed {
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnStatus {
    Completed,
    Failed,
    Interrupted,
}

pub trait Adapter {
    fn probe(&self, cfg: &AgentConfig) -> Result<Capabilities>;
    fn verify_source(&self, cfg: &AgentConfig, socket: &Path, thread: &str) -> Result<AttachSpec>;
    fn start(&self, spec: LaunchSpec) -> Result<LiveSession>;
    fn connect(&self, spec: AttachSpec) -> Result<LiveSession>;
}

pub fn for_harness(harness: Harness) -> Result<&'static dyn Adapter> {
    match harness {
        Harness::Codex => Ok(&codex::Codex),
        Harness::ClaudeCode => Err(Error::new(
            6,
            "adapter_unavailable",
            "Claude Code channel integration is unavailable.",
        )),
    }
}

pub fn runtime_dir() -> Result<tempfile::TempDir> {
    codex::temp_dir()
}
