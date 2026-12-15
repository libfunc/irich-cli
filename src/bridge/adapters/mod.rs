mod claude;
mod codex;

use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
};

use crate::api::Result;

use super::{
    approvals::{ApprovalOutcome, Decision, Prompt},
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
    pub custom_access: Option<LocalAccess>,
    pub custom_mcp: Option<McpAccess>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EffectiveProfile {
    pub mode: ProfileMode,
    pub inherited: bool,
    pub sandbox: String,
    pub approval_policy: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpAccess>,
}

/// Declared configuration and a verified live inventory are different scopes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum McpAccess {
    Conversation { tools_available: bool },
    Configuration { servers_configured: bool },
    Unknown,
}

/// Coarse descriptions only. Native configuration fields and paths stay local.
#[derive(Debug, Serialize)]
pub struct LocalAccess {
    sandbox: &'static str,
    approvals: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
}

impl LocalAccess {
    fn describe(sandbox: &str, approvals: &str, model: Option<&str>) -> Self {
        Self {
            sandbox: match sandbox {
                "readOnly" | "read-only" => "read_only",
                "workspaceWrite" | "workspace-write" | "workspace_read_write" => "workspace_write",
                "dangerFullAccess" | "danger-full-access" => "full_access",
                "externalSandbox" | "external-sandbox" => "external",
                _ => "locally_configured",
            },
            approvals: match approvals {
                "never" => "never",
                "on-request" => "on_request",
                "on-failure" => "on_failure",
                "untrusted" => "untrusted",
                "local_terminal" => "local_terminal",
                _ => "locally_configured",
            },
            model: model
                .filter(|name| *name != "locally_configured")
                .and_then(display_model),
        }
    }
}

impl EffectiveProfile {
    pub fn local_access(&self) -> LocalAccess {
        LocalAccess::describe(&self.sandbox, &self.approval_policy, Some(&self.model))
    }

    pub fn matches_offer(&self, live: &Self) -> bool {
        self.mode == live.mode
            && self.inherited == live.inherited
            && self.sandbox == live.sandbox
            && self.approval_policy == live.approval_policy
            && self.model == live.model
            && self.mcp.is_none_or(|offered| Some(offered) == live.mcp)
    }
}

pub(super) fn display_model(model: &str) -> Option<String> {
    fn component(value: &str, allow_colon: bool) -> bool {
        value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.')
                    || allow_colon && byte == b':'
            })
    }
    let valid = if let Some((provider, name)) = model.split_once('/') {
        component(provider, false) && component(name, true)
    } else {
        component(model, true)
    };
    (valid && model.len() <= 128).then(|| model.to_owned())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Source {
    pub thread_id: String,
    pub socket: SocketIdentity,
    pub process: ProcessIdentity,
    pub profile: Option<EffectiveProfile>,
    #[serde(default)]
    pub tools: Option<super::tools::Scope>,
}

pub struct LaunchSpec<'a> {
    pub agent: AgentConfig,
    pub runtime_dir: PathBuf,
    pub private_state: PathBuf,
    pub model: Option<String>,
    pub resume_thread: Option<String>,
    pub tools: Option<super::tools::Scope>,
    pub terminal_ready: &'a mut dyn FnMut(&TerminalTarget) -> Result<()>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AttachSpec {
    pub agent: AgentConfig,
    pub source: Source,
}

pub struct LiveSession {
    pub source: Source,
    pub terminal: Option<TerminalTarget>,
    pub interrupt: bool,
    pub approvals: bool,
    pub commands: mpsc::SyncSender<AdapterCommand>,
    pub events: mpsc::Receiver<AdapterEvent>,
    pub operational: mpsc::Receiver<()>,
}

impl LiveSession {
    pub fn is_operational(&self) -> bool {
        matches!(self.operational.try_recv(), Err(mpsc::TryRecvError::Empty))
    }
}

pub enum AdapterCommand {
    Send {
        command_id: String,
        text: String,
    },
    Interrupt {
        turn_id: String,
    },
    Answer {
        turn_id: String,
        request_id: String,
        decision: Decision,
    },
    Stop,
    Disconnect,
}

pub enum AdapterEvent {
    Started {
        turn_id: String,
    },
    Preview {
        turn_id: String,
        text: String,
        local_command: Option<LocalCommandStatus>,
    },
    Finished {
        turn_id: String,
        text: String,
        status: TurnStatus,
        local_command: Option<LocalCommandStatus>,
    },
    Busy,
    Rejected,
    ApprovalRequested {
        turn_id: String,
        prompt: Prompt,
    },
    ApprovalResolved {
        turn_id: String,
        request_id: String,
        request_fingerprint: String,
        status: ApprovalOutcome,
    },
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
pub enum LocalCommandStatus {
    Working,
    Complete,
    Failed,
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
    fn start(&self, spec: LaunchSpec<'_>) -> Result<LiveSession>;
    fn connect(&self, spec: AttachSpec) -> Result<LiveSession>;
    fn recover(
        &self,
        spec: AttachSpec,
        terminal: Option<TerminalTarget>,
        managed: bool,
    ) -> Result<LiveSession>;
    fn stop_owned(&self, _source: &Source, terminal: &TerminalTarget) -> Result<()> {
        terminal.stop_recovered()
    }
}

pub fn for_harness(harness: Harness) -> Result<&'static dyn Adapter> {
    match harness {
        Harness::Codex => Ok(&codex::Codex),
        Harness::ClaudeCode => Ok(&claude::Claude),
    }
}

pub fn open_claude(
    cfg: &AgentConfig,
    resume: &str,
    context: &super::journal::JournalContext,
    root: &Path,
) -> Result<()> {
    claude::open_interactive(cfg, resume, context, root)
}

pub fn runtime_dir() -> Result<tempfile::TempDir> {
    codex::temp_dir()
}
