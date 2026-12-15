//! Data and attribution for one-time native tool approvals.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{adapters::AdapterEvent, journal};

const LIFETIME: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    AllowOnce,
    Deny,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Allowed,
    Denied,
    Expired,
    OutcomeUnknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Prompt {
    pub request_id: String,
    pub request_fingerprint: String,
    pub action: String,
    pub scope: String,
    pub preview: String,
    pub expires_at: u64,
}

pub(crate) struct CodexRequest {
    id: Value,
    item: String,
    preview: String,
}

pub(super) fn safe_preview(value: &str) -> Option<&str> {
    matches!(value, "pwd" | "ls" | "git status" | "git status --short").then_some(value)
}

impl CodexRequest {
    pub fn read(message: &Value) -> Option<Self> {
        let method = message["method"].as_str()?;
        let params = &message["params"];
        if method != "item/commandExecution/requestApproval"
            || !params["networkApprovalContext"].is_null()
            || !params["additionalPermissions"].is_null()
        {
            return None;
        }
        let command = params["command"].as_str()?;
        // Use exact previews for commands whose arguments cannot disclose secret
        // project or shell content. Other commands and file diffs stay terminal-only.
        let command = safe_preview(command)?;
        if let Some(choices) = params["availableDecisions"].as_array()
            && !(choices.contains(&json!("accept")) && choices.contains(&json!("decline")))
        {
            return None;
        }
        let id = &message["id"];
        if !id.is_number() && !id.as_str().is_some_and(|id| id.len() <= 128) {
            return None;
        }
        let item = params["itemId"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 128)?;
        Some(Self {
            id: id.clone(),
            item: item.to_owned(),
            preview: command.to_owned(),
        })
    }

    pub fn bytes(&self) -> usize {
        self.id.to_string().len() + self.item.len() + self.preview.len()
    }

    pub fn open(self, turn: &str) -> crate::api::Result<OpenApproval> {
        let request_id = journal::random_id()?;
        let request_fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(
            serde_json::to_vec(&(&request_id, turn, &self.id, &self.item, &self.preview))
                .map_err(|_| crate::api::Error::local("Could not identify the tool approval."))?,
        ));
        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| crate::api::Error::local("The local clock is unavailable."))?
            .as_secs()
            + LIFETIME.as_secs();
        Ok(OpenApproval {
            prompt: Prompt {
                request_id,
                request_fingerprint,
                action: "Run a shell command".into(),
                scope: "Selected Codex conversation".into(),
                preview: self.preview,
                expires_at,
            },
            native_id: self.id,
            item: self.item,
            deadline: Instant::now() + LIFETIME,
            answered: false,
            closed: false,
        })
    }
}

pub(crate) struct OpenApproval {
    pub prompt: Prompt,
    native_id: Value,
    item: String,
    deadline: Instant,
    answered: bool,
    closed: bool,
}

impl OpenApproval {
    pub fn answer(&mut self, request_id: &str, decision: Decision) -> Option<Value> {
        if self.closed || self.answered || self.expired() || self.prompt.request_id != request_id {
            return None;
        }
        self.answered = true;
        let verdict = match decision {
            Decision::AllowOnce => "accept",
            Decision::Deny => "decline",
        };
        Some(json!({"id":self.native_id, "result":{"decision":verdict}}))
    }

    pub fn native_closed(&mut self, id: &Value) {
        if &self.native_id == id {
            self.closed = true;
        }
    }

    pub fn final_status(&self, item: &str, status: &str) -> Option<ApprovalOutcome> {
        if self.item != item {
            return None;
        }
        match status {
            "completed" => Some(ApprovalOutcome::Allowed),
            "declined" => Some(ApprovalOutcome::Denied),
            _ => Some(ApprovalOutcome::OutcomeUnknown),
        }
    }

    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub fn timeout_outcome(&self) -> ApprovalOutcome {
        if self.answered || self.closed {
            ApprovalOutcome::OutcomeUnknown
        } else {
            ApprovalOutcome::Expired
        }
    }

    pub fn resolved(self, turn_id: &str, status: ApprovalOutcome) -> AdapterEvent {
        AdapterEvent::ApprovalResolved {
            turn_id: turn_id.to_owned(),
            request_id: self.prompt.request_id,
            request_fingerprint: self.prompt.request_fingerprint,
            status,
        }
    }
}
