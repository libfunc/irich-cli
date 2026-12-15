//! The qualified native Claude Code Workspace policy and its launch preflight.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{channel::HARNESS_VERSION, journal};
use crate::api::{Error, Result};

pub const SETTINGS_FILE: &str = "settings.json";
const MAX_REPLY: u64 = 1024 * 1024;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(12);
const TOOLS: &str = "Bash,Read,Edit,Write,Glob,Grep";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Scope {
    private_state: PathBuf,
    login_name: String,
}

impl Scope {
    pub fn prepare(
        runtime: &Path,
        private_state: &Path,
        workspace: &Path,
        claude_home: &Path,
        mut preflight: Command,
    ) -> Result<Self> {
        if !cfg!(target_os = "macos") {
            return Err(unavailable(
                "Claude Code Workspace is qualified only on macOS.",
            ));
        }
        let login = Command::new("/usr/bin/id")
            .arg("-un")
            .env_clear()
            .output()
            .map_err(|_| unavailable("Could not verify the macOS policy account."))?;
        let login_name = std::str::from_utf8(&login.stdout)
            .ok()
            .map(str::trim)
            .filter(|name| {
                login.status.success()
                    && !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            .ok_or_else(|| unavailable("Could not verify the macOS policy account."))?;
        let scope = Self {
            private_state: private_state.to_owned(),
            login_name: login_name.to_owned(),
        };
        let personal = dirs::home_dir()
            .map(|home| home.join(".claude"))
            .ok_or_else(|| {
                unavailable("Could not verify that the Claude configuration is isolated.")
            })?;
        let personal = personal.canonicalize().unwrap_or(personal);
        if claude_home.starts_with(&personal) || personal.starts_with(claude_home) {
            return Err(unavailable(
                "Choose a dedicated --claude-home for Claude Code Workspace.",
            ));
        }
        for path in [runtime, private_state, claude_home] {
            if path.starts_with(workspace) || workspace.starts_with(path) {
                return Err(unavailable(
                    "Choose a Workspace separate from the Claude profile and bridge state.",
                ));
            }
        }
        if [workspace, runtime, private_state, claude_home]
            .iter()
            .any(|path| {
                !path.is_absolute()
                    || path
                        .to_str()
                        .is_none_or(|value| value.contains(['*', '?', '[', ']']))
            })
        {
            return Err(unavailable(
                "Workspace sandbox paths must be absolute paths without glob characters.",
            ));
        }
        scope.check_policy_sources(claude_home)?;
        journal::private_dir(&runtime.join("home"))?;
        journal::private_dir(&runtime.join("tmp"))?;
        let settings = scope.settings(runtime, workspace, claude_home);
        journal::save(&runtime.join(SETTINGS_FILE), &settings)?;
        configure(&mut preflight, runtime);
        preflight.args([
            "--print",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
            "--no-session-persistence",
        ]);
        let reply = inspect_settings(preflight)?;
        Self::check_settings(&reply, &settings)?;
        scope.check_policy_sources(claude_home)?;
        Ok(scope)
    }

    /// Keep the preflight's policy valid while the native channel is live.
    pub fn is_current(&self, runtime: &Path, workspace: &Path, claude_home: &Path) -> bool {
        self.check_policy_sources(claude_home).is_ok()
            && journal::read_optional::<Value>(&runtime.join(SETTINGS_FILE))
                .is_ok_and(|value| value == Some(self.settings(runtime, workspace, claude_home)))
    }

    fn settings(&self, runtime: &Path, workspace: &Path, claude_home: &Path) -> Value {
        let scratch = runtime.join("tmp");
        json!({
            "permissions": {
                "disableBypassPermissionsMode": "disable",
                "blockReadsOutsideWorkingDirectories": true,
                "blockWritesOutsideWorkingDirectories": true
            },
            "disableAllHooks": true,
            "disableBundledSkills": true,
            "disableClaudeAiConnectors": true,
            "autoMemoryEnabled": false,
            "sandbox": {
                "enabled": true,
                "failIfUnavailable": true,
                "allowUnsandboxedCommands": false,
                "autoAllowBashIfSandboxed": false,
                "excludedCommands": [],
                "filesystem": {
                    "denyRead": ["/"],
                    "allowRead": [
                        workspace, &scratch, Path::new("/System/Library"), Path::new("/usr/lib"),
                        Path::new("/usr/bin"), Path::new("/bin"), Path::new("/dev/null"),
                        Path::new("/dev/urandom")
                    ],
                    "allowWrite": [scratch],
                    "denyWrite": [claude_home, &self.private_state]
                },
                "network": {
                    "allowedDomains": [],
                    "allowAllUnixSockets": false,
                    "allowLocalBinding": false,
                    "strictAllowlist": true
                }
            }
        })
    }

    fn check_policy_sources(&self, claude_home: &Path) -> Result<()> {
        let system = Path::new("/Library/Application Support/ClaudeCode");
        let preferences = Path::new("/Library/Managed Preferences");
        for path in [
            system.join("managed-settings.json"),
            system.join("managed-settings.d"),
            system.join("managed-mcp.json"),
            preferences.join("com.anthropic.claudecode.plist"),
            preferences
                .join(&self.login_name)
                .join("com.anthropic.claudecode.plist"),
            claude_home.join("remote-settings.json"),
        ] {
            if !fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                return Err(unavailable(
                    "Claude Code Workspace could not exclude an overriding managed policy.",
                ));
            }
        }
        Ok(())
    }

    fn check_settings(reply: &str, settings: &Value) -> Result<()> {
        let mut initialized = None;
        let mut effective = None;
        for line in reply.lines() {
            let frame: Value = serde_json::from_str(line)
                .map_err(|_| unavailable("Claude Code did not return its Workspace settings."))?;
            if frame["type"] != "control_response" || frame["response"]["subtype"] != "success" {
                return Err(unavailable(
                    "Claude Code did not return its Workspace settings.",
                ));
            }
            let response = &frame["response"];
            let destination = match response["request_id"].as_str() {
                Some("workspace-init") => &mut initialized,
                Some("workspace-settings") => &mut effective,
                _ => {
                    return Err(unavailable(
                        "Claude Code returned an unexpected Workspace receipt.",
                    ));
                }
            };
            if destination.replace(response["response"].clone()).is_some() {
                return Err(unavailable(
                    "Claude Code returned a duplicate Workspace receipt.",
                ));
            }
        }
        let initialized = initialized
            .ok_or_else(|| unavailable("Claude Code did not confirm the native sandbox."))?;
        let effective = effective
            .ok_or_else(|| unavailable("Claude Code did not return its Workspace settings."))?;
        if initialized["claude_code_version"] != HARNESS_VERSION
            || initialized["sandbox_enabled"] != true
            || initialized["current_permission_mode"] != "default"
            || initialized["account"]["apiProvider"] != "firstParty"
            || !initialized["commands"]
                .as_array()
                .is_some_and(Vec::is_empty)
            || effective["effective"] != *settings
            || effective["sources"] != json!([{"source":"flagSettings","settings":settings}])
            || !effective["errors"].is_null()
            || effective["withheld"] == true
            || effective["served_settings_state"] != "ineligible"
            || effective["applied"]["outsideFileToolReadsBlocked"] != true
            || effective["applied"]["outsideFileToolWritesBlocked"] != true
        {
            return Err(unavailable(
                "Claude Code did not confirm the required unmanaged Workspace restrictions.",
            ));
        }
        // An authenticated interactive launch must not acquire a different account
        // during onboarding from the context used to evaluate managed policy.
        let account = &initialized["account"];
        if !["apiKeySource", "tokenSource"].iter().any(|source| {
            account[source]
                .as_str()
                .is_some_and(|value| !value.is_empty() && value != "none")
        }) {
            return Err(unavailable(
                "Sign in to the isolated Claude Code profile before starting Workspace.",
            ));
        }
        Ok(())
    }
}

pub fn configure(command: &mut Command, runtime: &Path) {
    let scratch = runtime.join("tmp");
    command
        .args([
            "--restricted",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--permission-mode",
            "manual",
            "--tools",
            TOOLS,
        ])
        .arg("--settings")
        .arg(runtime.join(SETTINGS_FILE))
        .env("HOME", runtime.join("home"))
        .env("TMPDIR", &scratch)
        .env("CLAUDE_CODE_TMPDIR", &scratch)
        .env("CLAUDE_CODE_DISABLE_CLAUDE_MDS", "1")
        .env("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1")
        .env("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1")
        .env("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1")
        .env("SHELL", "/bin/bash")
        .env("CLAUDE_CODE_SHELL", "/bin/bash");
}

fn inspect_settings(mut command: Command) -> Result<String> {
    const REQUESTS: &str = concat!(
        "{\"type\":\"control_request\",\"request_id\":\"workspace-init\",\"request\":{\"subtype\":\"initialize\"}}\n",
        "{\"type\":\"control_request\",\"request_id\":\"workspace-settings\",\"request\":{\"subtype\":\"get_settings\"}}\n",
    );
    let error = || unavailable("Could not verify the effective Claude Code Workspace policy.");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| error())?;
    let mut input = child.stdin.take().expect("the preflight owns stdin");
    let output = child.stdout.take().expect("the preflight owns stdout");
    let result = input.write_all(REQUESTS.as_bytes());
    drop(input);
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut reply = String::new();
        let result = output.take(MAX_REPLY + 1).read_to_string(&mut reply);
        let _ = send.send(result.map(|_| reply));
    });
    let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
    let success = result.is_ok()
        && loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                _ => break false,
            }
        };
    if !success {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error());
    }
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
        .and_then(std::result::Result::ok)
        .filter(|reply| reply.len() as u64 <= MAX_REPLY)
        .ok_or_else(error)
}

pub fn unavailable(message: &str) -> Error {
    Error::new(6, "profile_unverified", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_preflight_requires_the_effective_policy_and_a_locked_source() {
        let scope = Scope {
            private_state: PathBuf::from("/fake/private"),
            login_name: "fixture".into(),
        };
        let settings = scope.settings(
            Path::new("/fake/runtime"),
            Path::new("/fake/workspace"),
            Path::new("/fake/claude"),
        );
        let init = json!({"type":"control_response","response":{
            "subtype":"success","request_id":"workspace-init","response":{
                "claude_code_version":HARNESS_VERSION,"sandbox_enabled":true,
                "current_permission_mode":"default","commands":[],
                "account":{"apiProvider":"firstParty","tokenSource":"claude.ai"}
            }
        }});
        let effective = json!({"type":"control_response","response":{
            "subtype":"success","request_id":"workspace-settings","response":{
                "effective": settings,"sources":[{"source":"flagSettings","settings":settings}],
                "served_settings_state":"ineligible",
                "applied":{"outsideFileToolReadsBlocked":true,"outsideFileToolWritesBlocked":true}
            }
        }});
        let verify = |initialized: &Value, actual: &Value| {
            Scope::check_settings(&format!("{initialized}\n{actual}\n"), &settings)
        };
        assert!(verify(&init, &effective).is_ok());

        let mut inactive = init.clone();
        inactive["response"]["response"]["sandbox_enabled"] = false.into();
        assert!(verify(&inactive, &effective).is_err());
        let mut unauthenticated = init.clone();
        unauthenticated["response"]["response"]["account"]["tokenSource"] = "none".into();
        assert!(verify(&unauthenticated, &effective).is_err());
        let mut changed = effective.clone();
        changed["response"]["response"]["effective"]["sandbox"]["allowUnsandboxedCommands"] =
            true.into();
        assert!(verify(&init, &changed).is_err());
        let mut managed = effective.clone();
        managed["response"]["response"]["sources"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "source":"policySettings","settings":{"sandbox":{"enabled":false}}
            }));
        assert!(verify(&init, &managed).is_err());
        let mut pending = effective;
        pending["response"]["response"]["served_settings_state"] = "pending".into();
        assert!(verify(&init, &pending).is_err());
    }
}
