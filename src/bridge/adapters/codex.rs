use serde_json::{Value, json};
use std::{
    io,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread,
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket, client::client_with_config, protocol::WebSocketConfig};

use super::{
    Adapter, AdapterCommand, AdapterEvent, AgentConfig, AttachSpec, Capabilities, EffectiveProfile,
    LaunchSpec, LiveSession, Source, TurnStatus,
};
use crate::{
    api::{Error, Result},
    bridge::{
        approvals::{CodexRequest, OpenApproval},
        config::ProfileMode,
        terminal::{ProcessIdentity, SocketIdentity, TerminalTarget},
    },
};

const CALL_TIMEOUT: Duration = Duration::from_secs(8);
const READ_TIMEOUT: Duration = Duration::from_millis(100);
const RECEIPT_LIMIT: usize = 256 * 1024;
const PREVIEW_LIMIT: usize = 32 * 1024;
const PREVIEW_INTERVAL: Duration = Duration::from_millis(250);
// A 256 KiB UTF-8 answer can take more than 1 MiB after JSON escaping.
const APP_SERVER_MESSAGE_LIMIT: usize = 2 * 1024 * 1024;
// Before the start receipt we can hold the deltas and the final copy together.
const EARLY_EVENTS_LIMIT: usize = 3 * RECEIPT_LIMIT;
const WORKSPACE_PROFILE: &str = "irich_workspace";
const ONLY_VERSION: &str = "0.177.4";
const ONLY_MODEL: &str = "gpt-5.4";
const ONLY_FEATURES: &[&str] = &[
    "shell_tool",
    "apps",
    "hooks",
    "view_image",
    "image_generation",
    "goals",
    "multi_agent_v2",
    "tool_suggest",
    "plugins",
    "remote_plugin",
    "auth_elicitation",
    "computer_use",
    "request_permissions",
    "request_permissions_tool",
    "memory_tool",
    "search_tool",
];
use crate::bridge::tools;

pub(super) struct Codex;

impl Adapter for Codex {
    fn probe(&self, cfg: &AgentConfig) -> Result<Capabilities> {
        let terminal = TerminalTarget::available();
        let mut capabilities = Capabilities {
            version: Some(version(&cfg.binary)?),
            terminal,
            custom_mcp: (cfg.mode == ProfileMode::Custom).then_some(super::McpAccess::Unknown),
            ..Capabilities::default()
        };
        if !terminal {
            capabilities
                .issues
                .push("GNU Screen is required for detached terminals.".into());
        }
        let tmp = temp_dir()?;
        let policy = match Policy::new(cfg, &[tmp.path()]) {
            Ok(policy) => policy,
            Err(error) => {
                capabilities.issues.push(error.message().to_owned());
                return Ok(capabilities);
            }
        };
        let mut server = match start_server(cfg, &policy, tmp.path()) {
            Ok(server) => server,
            Err(_) => {
                capabilities
                    .issues
                    .push("Could not verify the Unix App Server protocol.".into());
                return Ok(capabilities);
            }
        };
        capabilities.protocol = Some(server.rpc.version.clone());
        capabilities.login = Some(server.rpc.logged_in()?);
        if capabilities.login == Some(false) {
            capabilities
                .issues
                .push("Log in with Codex in the selected local profile.".into());
        }
        if cfg.mode == ProfileMode::Custom {
            capabilities.attach_live = capabilities.login == Some(true);
            if let Ok(config) = server.rpc.request(
                "config/read",
                json!({"cwd":cfg.workspace,"includeLayers":false}),
            ) {
                let config = &config["config"];
                capabilities.custom_mcp = Some(configured_mcp(config));
                capabilities.custom_access = Some(super::LocalAccess::describe(
                    config["sandbox_mode"].as_str().unwrap_or_default(),
                    config["approval_policy"].as_str().unwrap_or_default(),
                    cfg.model.as_deref().or_else(|| config["model"].as_str()),
                ));
            }
            capabilities.issues.push(
                "Custom policy and queue support are checked on the selected conversation.".into(),
            );
        }
        if cfg.mode == ProfileMode::Workspace {
            if policy.verify_workspace(cfg, tmp.path()).is_ok() {
                capabilities.issues.push(
                    "The filesystem probe passed. Workspace and MCP restrictions are checked again at launch.".into(),
                );
            } else {
                capabilities
                    .issues
                    .push("The Workspace filesystem probe failed.".into());
            }
        }
        let policy_ready = match cfg.mode {
            ProfileMode::Workspace => policy.verify_workspace(cfg, tmp.path()).is_ok(),
            ProfileMode::Custom => true,
            ProfileMode::IrichOnly => policy.verify_only(&mut server.rpc, tmp.path()).is_ok(),
        };
        if terminal && capabilities.login == Some(true) && policy_ready {
            capabilities.new = true;
            capabilities.correlate_turns = true;
            capabilities.resume_same = true;
            capabilities.interrupt = true;
            capabilities.approvals = cfg.mode == ProfileMode::Custom;
            capabilities.profiles.push(cfg.mode);
        }
        capabilities.issues.push(
            "Terminal launch, turn correlation, interrupt, and tool readiness are reported per live session.".into(),
        );
        Ok(capabilities)
    }

    fn verify_source(&self, cfg: &AgentConfig, socket: &Path, thread: &str) -> Result<AttachSpec> {
        if cfg.mode != ProfileMode::Custom {
            return Err(profile_error(
                "Select Custom to inherit an existing Codex conversation's actual permissions.",
            ));
        }
        validate_thread(thread)?;
        let socket = SocketIdentity::read(socket)?;
        let (mut rpc, process) = Rpc::open(&socket, None)?;
        rpc.check_home(configured_home(cfg).as_deref())?;
        rpc.require_loaded(thread, true)?;
        if !rpc.logged_in()? {
            return Err(login_required());
        }
        rpc.check_queue(thread)?;
        let profile = attached_profile(&mut rpc, cfg, thread)?;
        Ok(AttachSpec {
            agent: cfg.clone(),
            source: Source {
                thread_id: thread.to_owned(),
                socket,
                process,
                profile: Some(profile),
                tools: None,
            },
        })
    }

    fn start(&self, spec: LaunchSpec<'_>) -> Result<LiveSession> {
        let cfg = &spec.agent;
        if cfg.mode == ProfileMode::IrichOnly && spec.tools.is_none() {
            return Err(profile_error(
                "The exclusive i.rich profile requires a paired device session.",
            ));
        }
        let policy = Policy::new(cfg, &[&spec.private_state, &spec.runtime_dir])?;
        policy.verify_workspace(cfg, &spec.runtime_dir)?;
        let mut server = start_server(cfg, &policy, &spec.runtime_dir)?;
        if !server.rpc.logged_in()? {
            return Err(login_required());
        }
        let cwd = if cfg.mode == ProfileMode::IrichOnly {
            &spec.runtime_dir
        } else {
            &cfg.workspace
        };
        let mut params = json!({
            "cwd": cwd,
            "ephemeral": false,
            "historyMode": "paginated",
            "serviceName": "irich_bridge",
        });
        if let Some(model) = &spec.model {
            params["model"] = json!(model);
            params["allowProviderModelFallback"] = json!(false);
        }
        if cfg.mode == ProfileMode::Workspace {
            params["permissions"] = json!(WORKSPACE_PROFILE);
            params["approvalPolicy"] = json!("never");
        }
        if cfg.mode == ProfileMode::IrichOnly {
            policy.verify_only(&mut server.rpc, cwd)?;
            params["model"] = json!(ONLY_MODEL);
            params["modelProvider"] = json!("openai");
            params["allowProviderModelFallback"] = json!(false);
            params["sandbox"] = json!("read-only");
            params["approvalPolicy"] = json!("never");
            params["useSearchMcp"] = json!(false);
        }
        let method = if let Some(thread) = &spec.resume_thread {
            validate_thread(thread)?;
            params["threadId"] = json!(thread);
            params["excludeTurns"] = json!(true);
            let params = params.as_object_mut().expect("params object");
            for key in [
                "ephemeral",
                "historyMode",
                "serviceName",
                "allowProviderModelFallback",
            ] {
                params.remove(key);
            }
            "thread/resume"
        } else {
            if spec.tools.is_some() {
                params["dynamicTools"] = json!(managed_tools(cfg.mode));
            }
            "thread/start"
        };
        let result = server.rpc.request(method, params)?;
        let thread_id = read_thread_id(&result)?.to_owned();
        if spec
            .resume_thread
            .as_ref()
            .is_some_and(|requested| requested != &thread_id)
        {
            return Err(wrong_thread());
        }
        let profile = policy.effective_profile(cfg, &result, false)?;
        if cfg.mode == ProfileMode::IrichOnly
            && result["cwd"]
                .as_str()
                .and_then(|path| std::fs::canonicalize(path).ok())
                .as_deref()
                != Some(cwd.as_path())
        {
            return Err(profile_error(
                "Codex did not confirm the isolated working directory.",
            ));
        }
        if spec
            .model
            .as_ref()
            .is_some_and(|model| model != &profile.model)
        {
            return Err(profile_error(
                "Codex did not confirm the locally selected model.",
            ));
        }
        server.rpc.check_queue(&thread_id)?;
        if cfg.mode == ProfileMode::Workspace {
            let inventory = server.rpc.request(
                "mcpServerStatus/list",
                json!({"threadId":thread_id,"limit":100}),
            )?;
            if !inventory["data"].as_array().is_some_and(Vec::is_empty)
                || !inventory["nextCursor"].is_null()
            {
                return Err(profile_error(
                    "The selected profile exposes an unverified MCP tool inventory.",
                ));
            }
        }

        // Naming materializes the otherwise empty rollout so another client can resume it.
        if spec.resume_thread.is_none() {
            server.rpc.request(
                "thread/name/set",
                json!({"threadId":thread_id,"name":"i.rich conversation"}),
            )?;
        }
        let locator = format!("unix://{}", server.socket.locator.display());
        let mut tui = if cfg.mode == ProfileMode::IrichOnly {
            let mut command = policy.command(cfg);
            command.args([
                "--model",
                ONLY_MODEL,
                "--sandbox",
                "read-only",
                "--ask-for-approval",
                "never",
            ]);
            command
        } else {
            policy.client_command(cfg)
        };
        tui.current_dir(cwd);
        tui.args(["--remote", &locator, "resume", &thread_id]);
        let (terminal, mut tui) = TerminalTarget::start(&spec.runtime_dir, "irich", &tui)?;
        thread::sleep(Duration::from_millis(300));
        if !terminal.is_live() {
            let _ = tui.try_wait();
            return Err(Error::local("The Codex terminal exited during startup."));
        }
        if cfg.mode == ProfileMode::IrichOnly
            && let Err(error) =
                verify_exclusive_thread(&mut server.rpc, &policy.home, cwd, &thread_id)
        {
            let _ = terminal.stop_owned(&mut tui);
            return Err(error);
        }
        let source = Source {
            thread_id,
            socket: server.socket.clone(),
            process: server.process.clone(),
            profile: Some(profile),
            tools: spec.tools,
        };
        let Server { rpc, mut child, .. } = server;
        let processes = OwnedProcesses {
            app: child.0.take(),
            verified_app: source.process.clone(),
            terminal,
            tui: Some(tui),
        };
        Ok(run_adapter(rpc, source, Some(processes)))
    }

    fn connect(&self, mut spec: AttachSpec) -> Result<LiveSession> {
        if spec.agent.mode != ProfileMode::Custom {
            return Err(profile_error(
                "Existing Codex conversations retain their Custom permissions.",
            ));
        }
        let source = &mut spec.source;
        let (mut rpc, _) = Rpc::open(&source.socket, Some(&source.process))?;
        rpc.check_home(configured_home(&spec.agent).as_deref())?;
        rpc.require_loaded(&source.thread_id, true)?;
        if !rpc.logged_in()? {
            return Err(login_required());
        }
        rpc.check_queue(&source.thread_id)?;
        let profile = attached_profile(&mut rpc, &spec.agent, &source.thread_id)?;
        if source
            .profile
            .as_ref()
            .is_some_and(|offered| !offered.matches_offer(&profile))
        {
            return Err(profile_error(
                "The local conversation settings changed. Share it again.",
            ));
        }
        source.profile = Some(profile);
        Ok(run_adapter(rpc, spec.source, None))
    }

    fn recover(
        &self,
        spec: AttachSpec,
        terminal: Option<TerminalTarget>,
        managed: bool,
    ) -> Result<LiveSession> {
        let source = spec.source;
        let (mut rpc, _) = Rpc::open(&source.socket, Some(&source.process))?;
        let profile = source.profile.as_ref().ok_or_else(unavailable)?;
        if profile.mode != spec.agent.mode || profile.inherited == managed {
            return Err(unavailable());
        }
        rpc.check_home(configured_home(&spec.agent).as_deref())?;
        rpc.require_loaded(&source.thread_id, false)?;
        if profile.mode == ProfileMode::IrichOnly {
            if !managed || source.tools.is_none() {
                return Err(unavailable());
            }
            // The verified locator is created in the managed runtime. Codex can
            // place the physical socket in a separate daemon directory.
            let cwd = source
                .socket
                .locator
                .parent()
                .ok_or_else(unavailable)?
                .canonicalize()
                .map_err(|_| unavailable())?;
            let cwd = cwd.as_path();
            let policy = Policy::new(&spec.agent, &[cwd])?;
            policy.verify_only(&mut rpc, cwd)?;
            // Resuming a verified *loaded* thread without overrides returns
            // its live settings. The metadata-only thread read lacks them.
            let effective = rpc.request(
                "thread/resume",
                json!({"threadId":source.thread_id,"excludeTurns":true}),
            )?;
            if read_thread_id(&effective)? != source.thread_id
                || !effective["thread"]["turns"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
                || effective["modelProvider"] != "openai"
            {
                return Err(profile_error(
                    "Codex did not confirm the live exclusive profile.",
                ));
            }
            policy.effective_profile(&spec.agent, &effective, false)?;
            verify_exclusive_thread(&mut rpc, &policy.home, cwd, &source.thread_id)?;
        }
        rpc.check_queue(&source.thread_id)?;
        if !rpc.logged_in()? {
            return Err(login_required());
        }
        let owned = if managed {
            Some(OwnedProcesses {
                verified_app: source.process.clone(),
                app: None,
                terminal: terminal
                    .filter(TerminalTarget::is_live)
                    .ok_or_else(unavailable)?,
                tui: None,
            })
        } else {
            None
        };
        Ok(run_adapter(rpc, source, owned))
    }

    fn stop_owned(&self, source: &Source, terminal: &TerminalTarget) -> Result<()> {
        let terminal_result = terminal.stop_recovered();
        let server_result = source.process.stop_recovered();
        terminal_result.and(server_result)
    }
}

fn attached_profile(rpc: &mut Rpc, cfg: &AgentConfig, thread: &str) -> Result<EffectiveProfile> {
    let response = rpc.request(
        "thread/resume",
        json!({"threadId":thread,"excludeTurns":true}),
    )?;
    if read_thread_id(&response)? != thread {
        return Err(wrong_thread());
    }
    rpc.require_loaded(thread, true)?;
    let mut profile = Policy::new(cfg, &[])?.effective_profile(cfg, &response, true)?;
    profile.mcp = Some(
        rpc.request(
            "mcpServerStatus/list",
            json!({"threadId":thread,"limit":100}),
        )
        .map_or(super::McpAccess::Unknown, |page| conversation_mcp(&page)),
    );
    Ok(profile)
}

fn configured_mcp(config: &Value) -> super::McpAccess {
    use super::McpAccess;
    let Some(servers) = config["mcp_servers"].as_object() else {
        return McpAccess::Unknown;
    };
    if servers.values().any(|server| {
        server.is_object()
            && server
                .get("enabled")
                .is_none_or(|enabled| enabled.as_bool() == Some(true))
    }) {
        return McpAccess::Configuration {
            servers_configured: true,
        };
    }
    // Plugins can supply MCP servers outside the explicit map.
    if servers
        .values()
        .all(|server| server["enabled"].as_bool() == Some(false))
        && config["plugins"].as_object().is_some_and(|plugins| {
            plugins
                .values()
                .all(|plugin| plugin["enabled"].as_bool() == Some(false))
        })
    {
        return McpAccess::Configuration {
            servers_configured: false,
        };
    }
    McpAccess::Unknown
}

fn conversation_mcp(page: &Value) -> super::McpAccess {
    use super::McpAccess;
    let Some(servers) = page["data"].as_array() else {
        return McpAccess::Unknown;
    };
    if servers.iter().any(|server| {
        server["tools"]
            .as_object()
            .is_some_and(|tools| !tools.is_empty())
    }) {
        return McpAccess::Conversation {
            tools_available: true,
        };
    }
    if page["nextCursor"].is_null() && servers.iter().all(|server| server["tools"].is_object()) {
        return McpAccess::Conversation {
            tools_available: false,
        };
    }
    McpAccess::Unknown
}

fn managed_tools(mode: ProfileMode) -> Vec<Value> {
    tools::definitions()
        .into_iter()
        .filter(|tool| mode != ProfileMode::IrichOnly || tool["name"] != "irich_file")
        .map(|mut tool| {
            tool["type"] = json!("function");
            tool
        })
        .collect()
}

const MAX_ROLLOUT_METADATA: u64 = 256 * 1024;

/// Codex 0.177.4 persists the dynamic tool registration in the first rollout
/// metadata record. Read that record only, from the verified isolated home.
fn verify_rollout_tools(home: &Path, path: &Path, thread: &str) -> Result<()> {
    use std::{
        fs::{self, OpenOptions},
        io::{BufRead, BufReader, Read},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let invalid = || profile_error("Codex did not confirm the registered exclusive i.rich tools.");
    let path = fs::canonicalize(path).map_err(|_| invalid())?;
    if !path.starts_with(home.join("sessions")) || path.extension().is_none_or(|ext| ext != "jsonl")
    {
        return Err(invalid());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid())?;
    let metadata = file.metadata().map_err(|_| invalid())?;
    if !metadata.is_file()
        || metadata.uid() != crate::bridge::terminal::owner_uid()
        || metadata.nlink() != 1
    {
        return Err(invalid());
    }
    let mut line = Vec::new();
    BufReader::new(file.take(MAX_ROLLOUT_METADATA + 1))
        .read_until(b'\n', &mut line)
        .map_err(|_| invalid())?;
    if line.last() != Some(&b'\n') || line.len() as u64 > MAX_ROLLOUT_METADATA {
        return Err(invalid());
    }
    let receipt: Value = serde_json::from_slice(&line).map_err(|_| invalid())?;
    let payload = &receipt["payload"];
    if receipt["ordinal"] != 0
        || receipt["type"] != "session_meta"
        || payload["id"] != thread
        || payload["session_id"] != thread
        || payload["cli_version"] != ONLY_VERSION
        || payload["model_provider"] != "openai"
    {
        return Err(invalid());
    }
    let mut registered = payload["dynamic_tools"]
        .as_array()
        .cloned()
        .ok_or_else(invalid)?;
    for tool in &mut registered {
        let properties = tool.as_object_mut().ok_or_else(invalid)?;
        if properties.get("outputSchema").is_some_and(Value::is_null) {
            properties.remove("outputSchema");
        }
        if properties
            .get("deferLoading")
            .is_some_and(|flag| flag == false)
        {
            properties.remove("deferLoading");
        }
    }
    if registered != managed_tools(ProfileMode::IrichOnly) {
        return Err(invalid());
    }
    Ok(())
}

fn verify_exclusive_thread(rpc: &mut Rpc, home: &Path, cwd: &Path, thread: &str) -> Result<()> {
    let inventory = rpc.request(
        "mcpServerStatus/list",
        json!({"threadId":thread,"limit":100}),
    )?;
    if !inventory["data"].as_array().is_some_and(Vec::is_empty)
        || !inventory["nextCursor"].is_null()
    {
        return Err(profile_error(
            "The selected profile exposes an unverified MCP tool inventory.",
        ));
    }
    let info = rpc.request(
        "thread/read",
        json!({"threadId":thread,"includeTurns":false}),
    )?;
    let native = &info["thread"];
    if native["id"] != thread
        || native["ephemeral"] != false
        || native["model"] != ONLY_MODEL
        || native["modelProvider"] != "openai"
        || native["cwd"]
            .as_str()
            .and_then(|path| std::fs::canonicalize(path).ok())
            .as_deref()
            != Some(cwd)
    {
        return Err(profile_error(
            "Codex did not confirm the exclusive native thread and model.",
        ));
    }
    let path = native["path"]
        .as_str()
        .ok_or_else(|| profile_error("Codex did not report the registered thread metadata."))?;
    verify_rollout_tools(home, Path::new(path), thread)
}

fn version(binary: &Path) -> Result<String> {
    let output = Command::new(binary)
        .arg("--version")
        .env_clear()
        .output()
        .map_err(|_| Error::local("Could not check the configured Codex executable."))?;
    let value = String::from_utf8_lossy(&output.stdout);
    value
        .trim()
        .strip_prefix("codex-cli ")
        .filter(|_| output.status.success())
        .filter(|version| valid_version(version))
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::new(
                6,
                "adapter_unavailable",
                "The configured binary did not report a Codex CLI version.",
            )
        })
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
}

fn configured_home(cfg: &AgentConfig) -> Option<PathBuf> {
    cfg.codex_home.clone().or_else(|| {
        dirs::home_dir().map(|home| {
            let path = home.join(".codex");
            path.canonicalize().unwrap_or(path)
        })
    })
}

fn validate_thread(thread: &str) -> Result<()> {
    if thread.is_empty()
        || thread.len() > 128
        || thread
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !b"_:-".contains(&byte))
    {
        return Err(Error::usage("Provide the exact Codex thread ID."));
    }
    Ok(())
}

fn read_thread_id(value: &Value) -> Result<&str> {
    let id = value["thread"]["id"].as_str().ok_or_else(wrong_thread)?;
    validate_thread(id)?;
    Ok(id)
}

fn login_required() -> Error {
    Error::new(
        3,
        "harness_login_required",
        "Log in with Codex using the selected local profile.",
    )
}

fn profile_error(message: &str) -> Error {
    Error::new(6, "profile_unverified", message)
}

fn wrong_thread() -> Error {
    Error::new(
        6,
        "reconnect_required",
        "The exact Codex thread is unavailable. Resume it explicitly in the local terminal.",
    )
}

pub(super) fn temp_dir() -> Result<tempfile::TempDir> {
    let tmp = Path::new("/tmp")
        .canonicalize()
        .map_err(|_| Error::local("No local runtime directory is available."))?;
    tempfile::Builder::new()
        .prefix("irich-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(tmp)
        .map_err(|_| Error::local("Could not create a private local runtime directory."))
}

struct Policy {
    home: PathBuf,
    mode: ProfileMode,
    config: Vec<String>,
}

impl Policy {
    fn new(cfg: &AgentConfig, protected: &[&Path]) -> Result<Self> {
        let home =
            configured_home(cfg).ok_or_else(|| profile_error("No Codex profile is configured."))?;
        let mut config = Vec::new();
        if cfg.mode != ProfileMode::Custom {
            let private = cfg.codex_home.as_ref().ok_or_else(|| {
                profile_error("Configure an isolated --codex-home for the restricted profile.")
            })?;
            let personal = dirs::home_dir()
                .ok_or_else(|| profile_error("The user's home could not be verified."))?;
            let default = personal.join(".codex");
            let default = default.canonicalize().unwrap_or(default);
            use std::os::unix::fs::MetadataExt;
            let metadata = private
                .metadata()
                .map_err(|_| profile_error("The Codex home is unavailable."))?;
            if !metadata.is_dir()
                || metadata.uid() != crate::bridge::terminal::owner_uid()
                || metadata.mode() & 0o077 != 0
                || cfg.workspace.starts_with(private)
                || private.starts_with(&cfg.workspace)
                || private.starts_with(&default)
                || default.starts_with(private)
                || protected
                    .iter()
                    .any(|path| private.starts_with(path) || path.starts_with(private))
            {
                return Err(profile_error(
                    "Workspace requires a separate private Codex home.",
                ));
            }
        }
        if cfg.mode == ProfileMode::IrichOnly {
            if cfg.model.as_deref() != Some(ONLY_MODEL) {
                return Err(profile_error(
                    "Select --model gpt-5.4 for the verified Codex i.rich only profile.",
                ));
            }
            if version(&cfg.binary)? != ONLY_VERSION {
                return Err(profile_error(
                    "This Codex version has no verified exclusive tool profile.",
                ));
            }
            config.extend(
                ONLY_FEATURES
                    .iter()
                    .map(|feature| format!("features.{feature}=false")),
            );
            config.extend([
                "agents.enabled=false".into(),
                "features.default_mode_request_user_input=true".into(),
                r#"approval_policy="never""#.into(),
                r#"sandbox_mode="read-only""#.into(),
                r#"web_search="disabled""#.into(),
                format!(r#"model="{ONLY_MODEL}""#),
                r#"model_provider="openai""#.into(),
                "mcp_servers={}".into(),
                "projects={}".into(),
                "plugins={}".into(),
            ]);
        }
        if cfg.mode == ProfileMode::Workspace {
            let private = &home;
            let default = dirs::home_dir()
                .ok_or_else(|| profile_error("The user's home could not be verified."))?
                .join(".codex");
            let mut filesystem = vec![
                (":minimal".to_owned(), "read"),
                (cfg.workspace.to_string_lossy().into_owned(), "write"),
                (private.to_string_lossy().into_owned(), "deny"),
                (default.to_string_lossy().into_owned(), "deny"),
            ];
            for path in protected {
                filesystem.push((path.to_string_lossy().into_owned(), "deny"));
            }
            let tmp = Path::new("/tmp")
                .canonicalize()
                .map_err(|_| profile_error("Could not resolve local sockets."))?;
            let daemon_sockets = tmp.join(format!(
                "codex-daemon-{}",
                crate::bridge::terminal::owner_uid()
            ));
            filesystem.push((daemon_sockets.to_string_lossy().into_owned(), "deny"));
            let filesystem = filesystem
                .into_iter()
                .map(|(key, mode)| format!("{}=\"{mode}\"", json!(key)))
                .collect::<Vec<_>>()
                .join(",");
            config.extend([
                format!("default_permissions=\"{WORKSPACE_PROFILE}\""),
                format!("permissions.{WORKSPACE_PROFILE}={{filesystem={{{filesystem}}},network={{enabled=false}}}}"),
                "approval_policy=\"never\"".into(),
                "features.apps=false".into(),
                "features.hooks=false".into(),
                "features.view_image=false".into(),
                "web_search=\"disabled\"".into(),
                "mcp_servers={}".into(),
                "projects={}".into(),
            ]);
        }
        Ok(Self {
            home,
            mode: cfg.mode,
            config,
        })
    }

    fn command(&self, cfg: &AgentConfig) -> Command {
        let mut command = self.client_command(cfg);
        for config in &self.config {
            command.arg("-c").arg(config);
        }
        command
    }

    fn client_command(&self, cfg: &AgentConfig) -> Command {
        let mut command = Command::new(&cfg.binary);
        command
            .env_clear()
            .env("CODEX_HOME", &self.home)
            .env(
                "HOME",
                if self.mode == ProfileMode::Custom {
                    dirs::home_dir().unwrap_or_else(|| self.home.clone())
                } else {
                    self.home.clone()
                },
            )
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("TERM", "xterm-256color")
            .env("LANG", "en_US.UTF-8")
            .current_dir(&cfg.workspace);
        command
    }

    fn verify_workspace(&self, cfg: &AgentConfig, runtime: &Path) -> Result<()> {
        if self.mode != ProfileMode::Workspace {
            return Ok(());
        }
        let outside = tempfile::NamedTempFile::new_in(runtime)
            .map_err(|_| profile_error("Could not prepare the Workspace sandbox probe."))?;
        let inside = tempfile::NamedTempFile::new_in(&cfg.workspace)
            .map_err(|_| profile_error("The configured workspace is not locally writable."))?;
        let mut command = self.command(cfg);
        let status = command.args([
            "sandbox", "-P", WORKSPACE_PROFILE, "--include-managed-config", "--", "/bin/sh",
            "-c", "test -r \"$1\" && printf x > \"$1\" && ! /bin/cat \"$2\" >/dev/null 2>&1 && ! (printf x > \"$2\") 2>/dev/null",
            "irich-probe",
        ])
        .arg(inside.path()).arg(outside.path())
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status()
        .map_err(|_| profile_error("Could not run the Workspace sandbox probe."))?;
        if !status.success()
            || std::fs::read(inside.path()).ok().as_deref() != Some(b"x")
            || outside.path().metadata().map(|meta| meta.len()).ok() != Some(0)
        {
            return Err(profile_error(
                "Codex could not enforce the Workspace filesystem restrictions.",
            ));
        }
        Ok(())
    }

    fn verify_only(&self, rpc: &mut Rpc, cwd: &Path) -> Result<()> {
        let result = rpc.request("config/read", json!({"cwd":cwd,"includeLayers":true}))?;
        let config = &result["config"];
        let disabled_dependencies = ["mcp_servers", "plugins", "projects"].iter().all(|key| {
            config[key].is_null()
                || config[key]
                    .as_object()
                    .is_some_and(|values| values.is_empty())
        });
        if rpc.version != ONLY_VERSION
            || !disabled_dependencies
            || config["approval_policy"] != "never"
            || config["sandbox_mode"] != "read-only"
            || config["web_search"] != "disabled"
            || !config["model_catalog_json"].is_null()
            || !config["openai_base_url"].is_null()
            || config["model_provider"]
                .as_str()
                .is_some_and(|provider| provider != "openai")
            || config["agents"]["enabled"] != false
            || config["features"]["default_mode_request_user_input"] != true
            || ONLY_FEATURES
                .iter()
                .any(|feature| config["features"][feature] != false)
        {
            return Err(profile_error(
                "Codex did not verify the exclusive i.rich tool policy.",
            ));
        }
        Ok(())
    }

    fn effective_profile(
        &self,
        cfg: &AgentConfig,
        result: &Value,
        inherited: bool,
    ) -> Result<EffectiveProfile> {
        let sandbox = result["sandbox"]["type"]
            .as_str()
            .filter(|value| {
                matches!(
                    *value,
                    "readOnly" | "workspaceWrite" | "dangerFullAccess" | "externalSandbox"
                )
            })
            .ok_or_else(|| profile_error("Codex did not report its effective sandbox."))?;
        let approval = result["approvalPolicy"].as_str().unwrap_or("configured");
        let model = result["model"]
            .as_str()
            .filter(|value| {
                !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
            })
            .ok_or_else(|| profile_error("Codex did not report its effective model."))?;
        if self.mode == ProfileMode::Workspace {
            let cwd = result["cwd"]
                .as_str()
                .and_then(|path| Path::new(path).canonicalize().ok());
            let roots = result["runtimeWorkspaceRoots"]
                .as_array()
                .filter(|roots| roots.len() == 1)
                .and_then(|roots| roots[0].as_str())
                .and_then(|path| Path::new(path).canonicalize().ok());
            if result["activePermissionProfile"]["id"] != WORKSPACE_PROFILE
                || sandbox != "workspaceWrite"
                || result["sandbox"]["networkAccess"] != false
                || cwd.as_ref() != Some(&cfg.workspace)
                || roots.as_ref() != Some(&cfg.workspace)
                || approval != "never"
            {
                return Err(profile_error(
                    "Codex did not confirm the Workspace sandbox and approval settings.",
                ));
            }
        }
        if self.mode == ProfileMode::IrichOnly
            && (sandbox != "readOnly"
                || result["sandbox"]["networkAccess"] != false
                || approval != "never"
                || model != ONLY_MODEL
                || !result
                    .get("activePermissionProfile")
                    .is_some_and(Value::is_null))
        {
            return Err(profile_error(
                "Codex did not verify the exclusive profile's model, sandbox and approval policy.",
            ));
        }
        Ok(EffectiveProfile {
            mode: self.mode,
            inherited,
            sandbox: sandbox.into(),
            approval_policy: approval.into(),
            model: model.into(),
            mcp: None,
        })
    }
}

struct Server {
    rpc: Rpc,
    socket: SocketIdentity,
    process: ProcessIdentity,
    child: KillOnDrop,
}

struct KillOnDrop(Option<Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = stop_child(child);
        }
    }
}

fn start_server(cfg: &AgentConfig, policy: &Policy, directory: &Path) -> Result<Server> {
    let path = directory.join("codex.sock");
    let locator = format!("unix://{}", path.display());
    let mut command = policy.command(cfg);
    let child = command
        .args(["app-server", "--listen", &locator])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::local("Could not start the local Codex App Server."))?;
    let mut guard = KillOnDrop(Some(child));
    let child = guard.0.as_mut().expect("the server guard owns its child");
    let process = ProcessIdentity::read(child.id())?;
    let deadline = Instant::now() + CALL_TIMEOUT;
    loop {
        if let Ok(socket) = SocketIdentity::read(&path)
            && let Ok((rpc, _)) = Rpc::open(&socket, Some(&process))
        {
            rpc.check_home(Some(&policy.home))?;
            return Ok(Server {
                rpc,
                socket,
                process,
                child: guard,
            });
        }
        if Instant::now() >= deadline || child.try_wait().ok().flatten().is_some() {
            return Err(Error::new(
                6,
                "adapter_unavailable",
                "Codex did not start a verified Unix App Server.",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

struct Rpc {
    socket: WebSocket<UnixStream>,
    next_id: u64,
    version: String,
    home: PathBuf,
    tool_calls: std::collections::VecDeque<Value>,
}

impl Rpc {
    fn open(
        socket: &SocketIdentity,
        process: Option<&ProcessIdentity>,
    ) -> Result<(Self, ProcessIdentity)> {
        let (stream, peer) = socket.connect(process)?;
        stream
            .set_read_timeout(Some(CALL_TIMEOUT))
            .map_err(|_| unavailable())?;
        stream
            .set_write_timeout(Some(CALL_TIMEOUT))
            .map_err(|_| unavailable())?;
        let settings = WebSocketConfig::default()
            .max_message_size(Some(APP_SERVER_MESSAGE_LIMIT))
            .max_frame_size(Some(APP_SERVER_MESSAGE_LIMIT));
        let (socket, _) = client_with_config("ws://localhost/", stream, Some(settings))
            .map_err(|_| unavailable())?;
        socket
            .get_ref()
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|_| unavailable())?;
        let mut rpc = Self {
            socket,
            next_id: 1,
            version: String::new(),
            home: PathBuf::new(),
            tool_calls: Default::default(),
        };
        let response = rpc.request(
            "initialize",
            json!({
                "clientInfo":{"name":"irich-bridge","version":env!("CARGO_PKG_VERSION")},
                "capabilities":{"experimentalApi":true},
            }),
        )?;
        rpc.version = response["userAgent"]
            .as_str()
            .and_then(|value| value.split_whitespace().next())
            // An existing server can keep the User-Agent product of its first client.
            .and_then(|product| product.split_once('/'))
            .map(|(_, version)| version)
            .filter(|value| valid_version(value))
            .ok_or_else(unavailable)?
            .to_owned();
        rpc.home = response["codexHome"]
            .as_str()
            .map(PathBuf::from)
            .ok_or_else(unavailable)?;
        rpc.write(json!({"method":"initialized"}))?;
        Ok((rpc, peer))
    }

    fn check_home(&self, expected: Option<&Path>) -> Result<()> {
        let home = self
            .home
            .canonicalize()
            .unwrap_or_else(|_| self.home.clone());
        if !home.is_absolute() || Some(home.as_path()) != expected {
            return Err(profile_error(
                "The App Server belongs to a different local Codex profile.",
            ));
        }
        Ok(())
    }

    fn logged_in(&mut self) -> Result<bool> {
        let account = self.request("account/read", json!({"refreshToken": false}))?;
        let requires_auth = account["requiresOpenaiAuth"]
            .as_bool()
            .ok_or_else(unavailable)?;
        Ok(!requires_auth || account["account"].is_object())
    }

    fn require_loaded(&mut self, thread: &str, idle: bool) -> Result<()> {
        let mut cursor = None::<String>;
        let mut loaded = false;
        for _ in 0..8 {
            let page = self.request("thread/loaded/list", json!({"cursor":cursor,"limit":100}))?;
            let data = page["data"].as_array().ok_or_else(unavailable)?;
            if data.iter().any(|id| id.as_str() == Some(thread)) {
                loaded = true;
                break;
            }
            cursor = page["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        if !loaded {
            return Err(wrong_thread());
        }
        let result = self.request(
            "thread/read",
            json!({"threadId":thread,"includeTurns":false}),
        )?;
        if read_thread_id(&result)? != thread || result["thread"]["ephemeral"] != false {
            return Err(wrong_thread());
        }
        if idle && result["thread"]["status"]["type"] != "idle" {
            return Err(Error::new(
                6,
                "session_busy",
                "The selected Codex thread is busy.",
            ));
        }
        Ok(())
    }

    fn check_queue(&mut self, thread: &str) -> Result<()> {
        let result = self
            .request("thread/queue/list", json!({"threadId":thread,"limit":1}))
            .map_err(|_| {
                Error::new(
                    6,
                    "adapter_unavailable",
                    "Codex did not verify its atomic start-if-idle queue.",
                )
            })?;
        if result["data"].as_array().is_none() {
            return Err(unavailable());
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.request_with(method, params, |_| {})
    }

    fn request_with(
        &mut self,
        method: &str,
        params: Value,
        mut observe: impl FnMut(Value),
    ) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.write(json!({"id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        while Instant::now() < deadline {
            let Some(message) = self.message()? else {
                continue;
            };
            if message["method"] == "item/tool/call" {
                if self.tool_calls.len() < 8 {
                    self.tool_calls.push_back(message);
                }
            } else if message.get("method").is_some() {
                observe(message);
            } else if message["id"] == id {
                return message
                    .get("result")
                    .filter(|_| message.get("error").is_none())
                    .cloned()
                    .ok_or_else(|| {
                        Error::new(
                            6,
                            "codex_request_rejected",
                            format!("Codex rejected {method}."),
                        )
                    });
            }
        }
        Err(unavailable())
    }

    fn write(&mut self, value: Value) -> Result<()> {
        self.socket
            .send(Message::text(value.to_string()))
            .map_err(|_| unavailable())
    }

    fn message(&mut self) -> Result<Option<Value>> {
        match self.socket.read() {
            Ok(Message::Text(text)) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|_| unavailable()),
            Ok(Message::Close(_)) => Err(unavailable()),
            Ok(Message::Ping(_)) => {
                self.socket.flush().map_err(|_| unavailable())?;
                Ok(None)
            }
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(None)
            }
            Err(_) => Err(unavailable()),
        }
    }
}

fn unavailable() -> Error {
    Error::new(
        6,
        "reconnect_required",
        "The verified Codex App Server connection is unavailable.",
    )
}

struct OwnedProcesses {
    app: Option<Child>,
    verified_app: ProcessIdentity,
    terminal: TerminalTarget,
    tui: Option<Child>,
}

impl OwnedProcesses {
    fn stop(&mut self) -> Result<()> {
        let terminal = match &mut self.tui {
            Some(child) => self.terminal.stop_owned(child),
            None => self.terminal.stop_recovered(),
        };
        let app = match &mut self.app {
            Some(child) => stop_child(child),
            None => self.verified_app.stop_recovered(),
        };
        terminal.and(app)
    }

    fn live(&mut self) -> bool {
        self.terminal.is_live()
            && match &mut self.app {
                Some(child) => child.try_wait().is_ok_and(|status| status.is_none()),
                None => self.verified_app.is_live(),
            }
    }
}

fn stop_child(child: &mut Child) -> Result<()> {
    if child.try_wait().map_err(|_| unavailable())?.is_none() {
        child.kill().map_err(|_| unavailable())?;
        child.wait().map_err(|_| unavailable())?;
    }
    Ok(())
}

fn run_adapter(mut rpc: Rpc, source: Source, mut owned: Option<OwnedProcesses>) -> LiveSession {
    let (commands, incoming) = mpsc::sync_channel(8);
    let (outgoing, events) = mpsc::sync_channel(16);
    let (native_link, operational) = mpsc::channel();
    let thread_id = source.thread_id.clone();
    let terminal = owned.as_ref().map(|processes| processes.terminal.clone());
    let tool_scope = source.tools.clone();
    thread::spawn(move || {
        let (tool_tx, tool_rx) = mpsc::channel();
        let mut requested = std::collections::BTreeSet::new();
        let mut active = None;
        let mut last_website_turn = None;
        let mut native_link = Some(native_link);
        let mut stop_requested = false;
        loop {
            for (key, result) in tool_rx.try_iter() {
                requested.remove(&key);
                if rpc.write(result).is_err() {
                    return;
                }
            }
            match incoming.try_recv() {
                Ok(AdapterCommand::Send { command_id, text }) if active.is_none() => {
                    match begin_turn(&mut rpc, &thread_id, &command_id, &text) {
                        Ok(Some((mut turn, early))) => {
                            last_website_turn = Some(turn.id.clone());
                            if outgoing
                                .send(AdapterEvent::Started {
                                    turn_id: turn.id.clone(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            for event in early {
                                turn.apply(event, &outgoing);
                                if turn.finished {
                                    break;
                                }
                            }
                            if !turn.finished {
                                active = Some(turn);
                            }
                        }
                        Ok(None) => {
                            let _ = outgoing.send(AdapterEvent::Busy);
                        }
                        Err(error) => {
                            native_link.take();
                            let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                            let _ = outgoing.send(AdapterEvent::ReconnectRequired {
                                reason: Some(error.message().to_owned()),
                            });
                            break;
                        }
                    }
                }
                Ok(AdapterCommand::Send { .. }) => {
                    let _ = outgoing.send(AdapterEvent::Busy);
                }
                Ok(AdapterCommand::Interrupt { turn_id }) => {
                    if let Some(turn) = active
                        .as_mut()
                        .filter(|turn| turn.id == turn_id && turn.is_remote())
                    {
                        let result = rpc.request_with(
                            "turn/interrupt",
                            json!({"threadId":thread_id,"turnId":turn_id}),
                            |message| {
                                forward(&thread_id, turn, message, &outgoing);
                            },
                        );
                        if result.is_err() && !turn.finished {
                            native_link.take();
                            let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                            break;
                        }
                        if turn.finished {
                            active = None;
                        }
                    }
                }
                Ok(AdapterCommand::Answer {
                    turn_id,
                    request_id,
                    decision,
                }) => {
                    if let Some(response) = active
                        .as_mut()
                        .filter(|turn| turn.id == turn_id && turn.is_remote())
                        .and_then(|turn| turn.approval.as_mut())
                        .and_then(|approval| approval.answer(&request_id, decision))
                        && rpc.write(response).is_err()
                    {
                        native_link.take();
                        let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                        break;
                    }
                }
                Ok(AdapterCommand::Stop) => {
                    stop_requested = true;
                    break;
                }
                Ok(AdapterCommand::Disconnect) | Err(TryRecvError::Disconnected) => return,
                Err(TryRecvError::Empty) => {}
            }
            while let Some(message) = rpc.tool_calls.pop_front() {
                native_tool(
                    message,
                    &thread_id,
                    tool_scope.as_ref(),
                    active.as_ref(),
                    false,
                    &mut requested,
                    &tool_tx,
                );
            }
            match rpc.message() {
                Ok(Some(message)) if message["method"] == "item/tool/call" => {
                    let idle = message["params"]["turnId"].as_str() != last_website_turn.as_deref();
                    native_tool(
                        message,
                        &thread_id,
                        tool_scope.as_ref(),
                        active.as_ref(),
                        idle,
                        &mut requested,
                        &tool_tx,
                    );
                }
                Ok(Some(message)) => {
                    if let Some(turn) = &mut active {
                        forward(&thread_id, turn, message, &outgoing);
                        if turn.finished {
                            active = None;
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    native_link.take();
                    let event = if active.is_some() {
                        AdapterEvent::OutcomeUnknown
                    } else {
                        AdapterEvent::ReconnectRequired { reason: None }
                    };
                    let _ = outgoing.send(event);
                    break;
                }
            }
            if let Some(turn) = &mut active {
                turn.publish_preview(&outgoing);
                if turn.approval.as_ref().is_some_and(OpenApproval::expired) {
                    let approval = turn.approval.take().expect("the expired approval");
                    let status = approval.timeout_outcome();
                    let _ = outgoing.send(approval.resolved(&turn.id, status));
                }
            }
            if let Some(processes) = &mut owned
                && !processes.live()
            {
                native_link.take();
                let _ = outgoing.send(if active.is_some() {
                    AdapterEvent::OutcomeUnknown
                } else {
                    AdapterEvent::ReconnectRequired { reason: None }
                });
                break;
            }
        }
        drop(native_link);
        if let Some(processes) = owned {
            wait_for_stop(processes, stop_requested, incoming, &outgoing);
        }
    });
    LiveSession {
        source,
        terminal,
        interrupt: true,
        approvals: true,
        commands,
        events,
        operational,
    }
}

fn native_tool(
    message: Value,
    thread: &str,
    scope: Option<&tools::Scope>,
    active: Option<&Turn>,
    idle_allowed: bool,
    requested: &mut std::collections::BTreeSet<String>,
    replies: &mpsc::Sender<(String, Value)>,
) {
    let Some(scope) = scope else {
        return;
    };
    let params = &message["params"];
    let id = &message["id"];
    let Some(name) = params["tool"]
        .as_str()
        .filter(|name| name.starts_with("irich_"))
    else {
        return;
    };
    let Some(turn) = params["turnId"].as_str() else {
        return;
    };
    if params["threadId"] != thread
        || !params["namespace"].is_null()
        || !(id.is_number() || id.is_string())
        || requested.len() >= 8
    {
        return;
    }
    let key = id.to_string();
    if !requested.insert(key.clone()) {
        return;
    }
    let website = match active {
        Some(active) if active.id == turn && !active.finished && active.is_remote() => true,
        None if idle_allowed => false,
        _ => {
            let _ = replies.send((
                key,
                native_tool_reply(id, tools::tool_error("turn_unattributed")),
            ));
            return;
        }
    };
    let root = scope.root.clone();
    let proof = tools::Proof::Codex {
        session: scope.session.clone(),
        thread: thread.to_owned(),
        native_turn: turn.to_owned(),
        website,
    };
    let replies = replies.clone();
    let id = id.clone();
    let name = name.to_owned();
    let arguments = params["arguments"].clone();
    thread::spawn(move || {
        let value = tools::invoke(&root, proof, &name, arguments)
            .unwrap_or_else(|error| tools::tool_error(error.code()));
        let _ = replies.send((key, native_tool_reply(&id, value)));
    });
}

fn native_tool_reply(id: &Value, value: Value) -> Value {
    json!({"id":id,"result":{"success":value.get("error").is_none(),
        "contentItems":[{"type":"inputText","text":value.to_string()}]}})
}

fn wait_for_stop(
    mut processes: OwnedProcesses,
    mut stop_requested: bool,
    incoming: Receiver<AdapterCommand>,
    outgoing: &SyncSender<AdapterEvent>,
) {
    if !stop_requested {
        let _ = outgoing.send(AdapterEvent::ReconnectRequired { reason: None });
    }
    loop {
        if !stop_requested {
            match incoming.recv() {
                Ok(AdapterCommand::Stop) => {}
                Ok(AdapterCommand::Disconnect) | Err(_) => return,
                Ok(_) => continue,
            }
        }
        match processes.stop() {
            Ok(()) => {
                let _ = outgoing.send(AdapterEvent::Stopped);
                return;
            }
            Err(error) => {
                if outgoing
                    .send(AdapterEvent::StopFailed {
                        reason: error.message().to_owned(),
                    })
                    .is_err()
                {
                    return;
                }
                stop_requested = false;
            }
        }
    }
}

fn begin_turn(
    rpc: &mut Rpc,
    thread: &str,
    command: &str,
    text: &str,
) -> Result<Option<(Turn, Vec<TurnEvent>)>> {
    let snapshot = rpc.request(
        "thread/read",
        json!({"threadId":thread,"includeTurns":false}),
    )?;
    if read_thread_id(&snapshot)? != thread || snapshot["thread"]["ephemeral"] != false {
        return Err(wrong_thread());
    }
    match snapshot["thread"]["status"]["type"].as_str() {
        Some("idle") => {}
        Some("active") => return Ok(None),
        _ => return Err(wrong_thread()),
    }
    let mut early = EarlyEvents::default();
    let staged = rpc.request_with(
        "thread/queue/add",
        json!({
            "threadId":thread,"clientUserMessageId":command,
            "input":[{"type":"text","text":text}],
        }),
        |message| early.observe(thread, message),
    )?;
    let submission = &staged["queuedSubmission"];
    let queued_id = submission["id"]
        .as_str()
        .filter(|id| {
            !id.is_empty() && id.len() <= 128 && submission["clientUserMessageId"] == command
        })
        .ok_or_else(|| Error::protocol("The Codex queue receipt did not identify this message."))?;
    if let Some(id) = early.started_by(command) {
        return Ok(Some(early.confirm(id, command)));
    }

    let start = rpc.request_with(
        "thread/queue/start",
        json!({"threadId":thread,"queuedSubmissionId":queued_id}),
        |message| early.observe(thread, message),
    );
    let id = match start {
        Ok(result) => {
            let id = result["turn"]["id"]
                .as_str()
                .filter(|id| !id.is_empty() && id.len() <= 128)
                .ok_or_else(|| {
                    Error::protocol("The Codex start receipt did not identify a turn.")
                })?;
            if result["turn"]["status"] != "inProgress" {
                return Err(Error::protocol(
                    "The Codex start receipt did not report an in-progress turn.",
                ));
            }
            id.to_owned()
        }
        Err(error) => {
            // The terminal can consume the same queued item first. Prove which turn
            // started via its fresh start notification and persisted client message ID.
            if let Some(id) = early.started_by(command) {
                return Ok(Some(early.confirm(id, command)));
            }

            // A successful delete of our still-queued entry proves that it did not start.
            let deleted = rpc.request_with(
                "thread/queue/delete",
                json!({"threadId":thread,"queuedSubmissionId":queued_id}),
                |message| early.observe(thread, message),
            );
            if deleted.is_ok_and(|reply| reply["deleted"] == true) {
                return Ok(None);
            }
            let deadline = Instant::now() + CALL_TIMEOUT;
            loop {
                if let Some(id) = early.started_by(command) {
                    break id;
                }
                if early.overflow || Instant::now() >= deadline {
                    return Err(error);
                }
                if let Some(message) = rpc.message()? {
                    early.observe(thread, message);
                }
            }
        }
    };
    Ok(Some(early.confirm(id, command)))
}

#[derive(Default)]
struct EarlyEvents {
    events: Vec<TurnEvent>,
    bytes: usize,
    overflow: bool,
}

impl EarlyEvents {
    fn observe(&mut self, thread: &str, message: Value) {
        if let Some(event) = TurnEvent::read(thread, &message) {
            self.bytes += event.bytes();
            if self.events.len() >= 128 || self.bytes > EARLY_EVENTS_LIMIT {
                self.overflow = true;
            } else if !self.overflow {
                self.events.push(event);
            }
        }
    }

    fn started_by(&self, command: &str) -> Option<String> {
        if self.overflow {
            return None;
        }
        let mut matching = self.events.iter().filter(|event| {
            matches!(
                &event.detail, TurnDetail::User { client_id: Some(id) } if id == command
            )
        });
        let first = &matching.next()?.turn_id;
        if matching.any(|event| &event.turn_id != first)
            || !self
                .events
                .iter()
                .any(|event| &event.turn_id == first && matches!(event.detail, TurnDetail::Started))
        {
            return None;
        }
        Some(first.clone())
    }

    fn confirm(self, id: String, command: &str) -> (Turn, Vec<TurnEvent>) {
        (
            Turn {
                id,
                command: command.to_owned(),
                assistant: Vec::new(),
                received_remote_input: false,
                contaminated: self.overflow,
                finished: false,
                approval: None,
                local_command: None,
                preview_changed: false,
                preview_sent: None,
            },
            self.events,
        )
    }
}

struct Turn {
    id: String,
    command: String,
    assistant: Vec<AssistantItem>,
    received_remote_input: bool,
    contaminated: bool,
    finished: bool,
    approval: Option<OpenApproval>,
    local_command: Option<super::LocalCommandStatus>,
    preview_changed: bool,
    preview_sent: Option<Instant>,
}

struct AssistantItem {
    id: String,
    text: String,
    complete: bool,
}

struct TurnEvent {
    turn_id: String,
    detail: TurnDetail,
}

enum TurnDetail {
    Started,
    Delta { item_id: String, text: String },
    Message { item_id: String, text: String },
    User { client_id: Option<String> },
    UserStarted { client_id: Option<String> },
    CommandStarted,
    Completed(TurnStatus),
    Approval(CodexRequest),
    NativeApprovalClosed(Value),
    CommandResult { item_id: String, status: String },
}

impl TurnEvent {
    fn read(thread: &str, message: &Value) -> Option<Self> {
        let params = &message["params"];
        if params["threadId"].as_str()? != thread {
            return None;
        }
        if message.get("id").is_some() {
            return Some(Self {
                turn_id: params["turnId"].as_str()?.to_owned(),
                detail: TurnDetail::Approval(CodexRequest::read(message)?),
            });
        }
        let item = &params["item"];
        let (turn_id, detail) = match message["method"].as_str()? {
            "item/agentMessage/delta" => (
                params["turnId"].as_str()?,
                TurnDetail::Delta {
                    item_id: params["itemId"].as_str()?.to_owned(),
                    text: params["delta"].as_str()?.to_owned(),
                },
            ),
            "item/completed" if item["type"] == "agentMessage" => (
                params["turnId"].as_str()?,
                TurnDetail::Message {
                    item_id: item["id"].as_str()?.to_owned(),
                    text: item["text"].as_str()?.to_owned(),
                },
            ),
            "item/started" if item["type"] == "userMessage" => (
                params["turnId"].as_str()?,
                TurnDetail::UserStarted {
                    client_id: item["clientId"].as_str().map(str::to_owned),
                },
            ),
            "item/started" if item["type"] == "commandExecution" => {
                (params["turnId"].as_str()?, TurnDetail::CommandStarted)
            }
            "item/completed" if item["type"] == "userMessage" => (
                params["turnId"].as_str()?,
                TurnDetail::User {
                    client_id: item["clientId"].as_str().map(str::to_owned),
                },
            ),
            "item/completed" if item["type"] == "commandExecution" => (
                params["turnId"].as_str()?,
                TurnDetail::CommandResult {
                    item_id: item["id"].as_str()?.to_owned(),
                    status: item["status"].as_str()?.to_owned(),
                },
            ),
            "serverRequest/resolved" => (
                "",
                TurnDetail::NativeApprovalClosed(params.get("requestId")?.clone()),
            ),
            "turn/started" => (params["turn"]["id"].as_str()?, TurnDetail::Started),
            "turn/completed" => {
                let turn = &params["turn"];
                let status = match turn["status"].as_str()? {
                    "completed" => TurnStatus::Completed,
                    "interrupted" => TurnStatus::Interrupted,
                    "failed" => TurnStatus::Failed,
                    _ => return None,
                };
                (turn["id"].as_str()?, TurnDetail::Completed(status))
            }
            _ => return None,
        };
        Some(Self {
            turn_id: turn_id.to_owned(),
            detail,
        })
    }

    fn bytes(&self) -> usize {
        self.turn_id.len()
            + match &self.detail {
                TurnDetail::Delta { item_id, text } | TurnDetail::Message { item_id, text } => {
                    item_id.len() + text.len()
                }
                TurnDetail::User { client_id } | TurnDetail::UserStarted { client_id } => {
                    client_id.as_ref().map_or(0, String::len)
                }
                TurnDetail::Started | TurnDetail::Completed(_) | TurnDetail::CommandStarted => 0,
                TurnDetail::Approval(request) => request.bytes(),
                TurnDetail::NativeApprovalClosed(id) => id.to_string().len(),
                TurnDetail::CommandResult { item_id, status } => item_id.len() + status.len(),
            }
    }
}

impl Turn {
    fn is_remote(&self) -> bool {
        self.received_remote_input && !self.contaminated
    }

    fn apply(&mut self, event: TurnEvent, outgoing: &SyncSender<AdapterEvent>) {
        if self.finished {
            return;
        }
        if let TurnDetail::NativeApprovalClosed(id) = &event.detail {
            if let Some(approval) = &mut self.approval {
                approval.native_closed(id);
            }
            return;
        }
        if event.turn_id != self.id {
            return;
        }
        match event.detail {
            TurnDetail::Started => {}
            TurnDetail::Delta { item_id, text } => self.append(item_id, text, false),
            TurnDetail::Message { item_id, text } => self.append(item_id, text, true),
            TurnDetail::User { client_id } => {
                if client_id.as_deref() == Some(self.command.as_str()) {
                    self.received_remote_input = true;
                } else {
                    self.lose_attribution(outgoing);
                }
            }
            TurnDetail::UserStarted { client_id } => {
                if self.received_remote_input && client_id.as_deref() != Some(self.command.as_str())
                {
                    self.lose_attribution(outgoing);
                }
            }
            TurnDetail::CommandStarted => {
                if self.is_remote() {
                    self.local_command = Some(super::LocalCommandStatus::Working);
                    self.preview_changed = true;
                }
            }
            TurnDetail::Approval(request) => {
                if self.is_remote()
                    && self.approval.is_none()
                    && let Ok(approval) = request.open(&self.id)
                {
                    let _ = outgoing.send(AdapterEvent::ApprovalRequested {
                        turn_id: self.id.clone(),
                        prompt: approval.prompt.clone(),
                    });
                    self.approval = Some(approval);
                }
            }
            TurnDetail::CommandResult { item_id, status } => {
                if self.is_remote() {
                    let progress = match status.as_str() {
                        "completed" => Some(super::LocalCommandStatus::Complete),
                        "failed" | "declined" => Some(super::LocalCommandStatus::Failed),
                        _ => None,
                    };
                    if let Some(progress) = progress {
                        self.local_command = Some(progress);
                        self.preview_changed = true;
                    }
                }
                if let Some(status) = self
                    .approval
                    .as_ref()
                    .and_then(|approval| approval.final_status(&item_id, &status))
                {
                    let approval = self.approval.take().expect("the completed approval");
                    let _ = outgoing.send(approval.resolved(&self.id, status));
                }
            }
            TurnDetail::NativeApprovalClosed(_) => unreachable!(),
            TurnDetail::Completed(status) => {
                self.finished = true;
                self.close_approval(outgoing);
                if !self.is_remote() {
                    let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                    return;
                }
                let text = self
                    .assistant
                    .drain(..)
                    .map(|item| item.text)
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let _ = outgoing.send(AdapterEvent::Finished {
                    turn_id: self.id.clone(),
                    text,
                    status,
                    local_command: self
                        .local_command
                        .filter(|step| *step != super::LocalCommandStatus::Working),
                });
            }
        }
    }

    fn lose_attribution(&mut self, outgoing: &SyncSender<AdapterEvent>) {
        self.contaminated = true;
        self.assistant.clear();
        self.local_command = None;
        self.preview_changed = self.preview_sent.is_some();
        self.close_approval(outgoing);
    }

    fn publish_preview(&mut self, outgoing: &SyncSender<AdapterEvent>) {
        if !self.preview_changed {
            return;
        }
        let mut text = String::new();
        if !self.contaminated {
            if !self.is_remote()
                || self
                    .preview_sent
                    .is_some_and(|sent| sent.elapsed() < PREVIEW_INTERVAL)
            {
                return;
            }
            for item in &self.assistant {
                if !text.is_empty() {
                    if text.len() + 2 >= PREVIEW_LIMIT {
                        break;
                    }
                    text.push_str("\n\n");
                }
                let mut end = item.text.len().min(PREVIEW_LIMIT - text.len());
                while !item.text.is_char_boundary(end) {
                    end -= 1;
                }
                text.push_str(&item.text[..end]);
                if end < item.text.len() {
                    break;
                }
            }
        }
        let event = AdapterEvent::Preview {
            turn_id: self.id.clone(),
            text,
            local_command: self.local_command,
        };
        // A slow viewer can miss a preview. The next snapshot and final result are independent.
        if outgoing.try_send(event).is_ok() {
            self.preview_changed = false;
            self.preview_sent = Some(Instant::now());
        }
    }

    fn close_approval(&mut self, outgoing: &SyncSender<AdapterEvent>) {
        if let Some(approval) = self.approval.take() {
            let status = approval.timeout_outcome();
            let _ = outgoing.send(approval.resolved(&self.id, status));
        }
    }

    fn append(&mut self, id: String, text: String, final_text: bool) {
        if !self.is_remote() {
            return;
        }
        let existing = self.assistant.iter().position(|item| item.id == id);
        if !final_text && existing.is_some_and(|index| self.assistant[index].complete) {
            return;
        }

        let current = self
            .assistant
            .iter()
            .map(|item| item.text.len())
            .sum::<usize>();
        let replaced = existing
            .filter(|_| final_text)
            .map_or(0, |index| self.assistant[index].text.len());
        let count = self.assistant.len() + usize::from(existing.is_none());
        let separators = 2 * count.saturating_sub(1);
        if count > 128
            || id.len() > 128
            || current - replaced + text.len() + separators > RECEIPT_LIMIT
        {
            self.contaminated = true;
            self.assistant.clear();
            self.local_command = None;
            self.preview_changed = self.preview_sent.is_some();
            return;
        }

        self.preview_changed = true;
        if let Some(index) = existing {
            let item = &mut self.assistant[index];
            if final_text {
                item.text = text;
                item.complete = true;
            } else {
                item.text.push_str(&text);
            }
        } else {
            self.assistant.push(AssistantItem {
                id,
                text,
                complete: final_text,
            });
        }
    }
}

fn forward(thread: &str, turn: &mut Turn, message: Value, outgoing: &SyncSender<AdapterEvent>) {
    if let Some(event) = TurnEvent::read(thread, &message) {
        turn.apply(event, outgoing);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn custom_mcp_metadata_reports_only_evidence_in_the_verified_scope() {
        use super::{configured_mcp, conversation_mcp};
        use crate::bridge::adapters::{McpAccess, display_model};
        use serde_json::json;

        assert_eq!(
            configured_mcp(&json!({"mcp_servers":{},"plugins":{}})),
            McpAccess::Configuration {
                servers_configured: false
            }
        );
        assert_eq!(
            configured_mcp(
                &json!({"mcp_servers":{"fixture":{"command":"private-command"}},"plugins":{}})
            ),
            McpAccess::Configuration {
                servers_configured: true
            }
        );
        assert_eq!(
            configured_mcp(&json!({"mcp_servers":{},"plugins":{"fixture":{"enabled":true}}})),
            McpAccess::Unknown
        );
        assert_eq!(
            conversation_mcp(&json!({"data":[{"tools":{}}],"nextCursor":"opaque"})),
            McpAccess::Unknown
        );
        assert_eq!(
            display_model("fixture/provider-model").as_deref(),
            Some("fixture/provider-model")
        );
        for path in [
            "/usr/bin/model",
            "../model",
            "provider/../model",
            "file:/private",
        ] {
            assert_eq!(display_model(path), None);
        }
    }

    #[test]
    fn restricted_rollout_requires_the_exact_native_tool_registration() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let dir = home.join("sessions");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("thread.jsonl");
        let mut receipt = json!({"ordinal":0,"type":"session_meta","payload":{
            "id":"thread","session_id":"thread","cli_version":ONLY_VERSION,"model_provider":"openai",
            "dynamic_tools":managed_tools(ProfileMode::IrichOnly)
        }});
        let save = |receipt: &Value| {
            std::fs::write(&file, format!("{receipt}\nprivate transcript never read")).unwrap()
        };
        save(&receipt);
        assert!(verify_rollout_tools(&home, &file, "thread").is_ok());
        assert!(verify_rollout_tools(&home, &file, "different").is_err());
        receipt["payload"]["dynamic_tools"].as_array_mut().unwrap()
            .push(json!({"type":"function","name":"shell","description":"unexpected","inputSchema":{"type":"object"}}));
        save(&receipt);
        assert!(verify_rollout_tools(&home, &file, "thread").is_err());
        let wrong = home.join("outside.jsonl");
        std::fs::copy(&file, &wrong).unwrap();
        assert!(verify_rollout_tools(&home, &wrong, "thread").is_err());
        receipt["payload"]
            .as_object_mut()
            .unwrap()
            .remove("dynamic_tools");
        save(&receipt);
        assert!(verify_rollout_tools(&home, &file, "thread").is_err());
    }

    use super::*;
    use std::{
        fs,
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixListener,
        },
    };

    struct Cleanup(Vec<ProcessIdentity>);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            for child in &self.0 {
                // These PIDs were spawned by this fixture and their start times are pinned.
                if child.is_live() {
                    unsafe { libc::kill(child.pid as i32, libc::SIGKILL) };
                }
            }
        }
    }

    #[test]
    fn partial_stop_stops_the_app_and_keeps_the_terminal_handle_for_retry() {
        let runtime = temp_dir().unwrap();
        let path = runtime.path();
        let screen = path.join("fixture-screen");
        let blocked = path.join("blocked");
        fs::write(&blocked, "").unwrap();
        fs::write(
            &screen,
            "#!/bin/sh\n[ ! -f \"$SCREENDIR/blocked\" ] || exit 1\nkill -TERM \"${2%%.*}\"\n",
        )
        .unwrap();
        fs::set_permissions(&screen, fs::Permissions::from_mode(0o700)).unwrap();

        let app = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let app_process = ProcessIdentity::read(app.id()).unwrap();
        let mut cleanup = Cleanup(vec![app_process.clone()]);
        let tui = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let terminal_process = ProcessIdentity::read(tui.id()).unwrap();
        cleanup.0.push(terminal_process.clone());
        let endpoint = path.join(format!("{}.irich", tui.id()));
        let _listener = UnixListener::bind(&endpoint).unwrap();
        let metadata = fs::symlink_metadata(endpoint).unwrap();
        let terminal = serde_json::from_value(json!({
            "binary": screen, "socket_dir": path, "name": "irich", "process": terminal_process,
            "device": metadata.dev(), "inode": metadata.ino(),
        }))
        .unwrap();

        let (commands, incoming) = mpsc::sync_channel(1);
        let (outgoing, events) = mpsc::sync_channel(1);
        let verified_app = app_process.clone();
        let adapter = thread::spawn(move || {
            wait_for_stop(
                OwnedProcesses {
                    app: Some(app),
                    verified_app,
                    terminal,
                    tui: Some(tui),
                },
                true,
                incoming,
                &outgoing,
            );
        });
        assert!(matches!(
            events.recv_timeout(CALL_TIMEOUT).unwrap(),
            AdapterEvent::StopFailed { .. }
        ));
        assert!(!app_process.is_live());
        assert!(terminal_process.is_live());

        fs::remove_file(blocked).unwrap();
        commands.send(AdapterCommand::Stop).unwrap();
        assert!(matches!(
            events.recv_timeout(CALL_TIMEOUT).unwrap(),
            AdapterEvent::Stopped
        ));
        adapter.join().unwrap();
        assert!(!terminal_process.is_live());
    }
}
