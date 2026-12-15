use serde_json::{Value, json};
use std::{
    io,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, SyncSender, TryRecvError},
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
        config::ProfileMode,
        journal,
        terminal::{ProcessIdentity, SocketIdentity, TerminalTarget},
    },
};

const CALL_TIMEOUT: Duration = Duration::from_secs(8);
const READ_TIMEOUT: Duration = Duration::from_millis(100);
const RECEIPT_LIMIT: usize = 256 * 1024;
const WORKSPACE_PROFILE: &str = "irich_workspace";

pub(super) struct Codex;

impl Adapter for Codex {
    fn probe(&self, cfg: &AgentConfig) -> Result<Capabilities> {
        let terminal = TerminalTarget::available();
        let mut capabilities = Capabilities {
            version: Some(version(&cfg.binary)?),
            terminal,
            ..Capabilities::default()
        };
        if !terminal {
            capabilities.issues.push("GNU Screen is required for detached terminals.".into());
        }
        if cfg.mode == ProfileMode::IrichOnly {
            capabilities.issues.push("The exclusive i.rich tool inventory has not been verified.".into());
        }
        let policy = match Policy::new(cfg, None) {
            Ok(policy) => policy,
            Err(_) => {
                capabilities.issues.push("Workspace requires a private --codex-home separate from the workspace and the default Codex profile.".into());
                return Ok(capabilities);
            }
        };
        let tmp = temp_dir()?;
        let mut server = match start_server(cfg, &policy, tmp.path()) {
            Ok(server) => server,
            Err(_) => {
                capabilities.issues.push("Could not verify the Unix App Server protocol.".into());
                return Ok(capabilities);
            }
        };
        capabilities.protocol = Some(server.rpc.version.clone());
        capabilities.login = Some(server.rpc.logged_in()?);
        if capabilities.login == Some(false) {
            capabilities.issues.push("Log in with Codex in the selected local profile.".into());
        }
        if cfg.mode == ProfileMode::Custom {
            capabilities.attach_live = true;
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
                capabilities.issues.push("The Workspace filesystem probe failed.".into());
            }
        }
        capabilities.issues.push(
            "Terminal launch, turn correlation, interrupt, and tool readiness are reported per live session.".into(),
        );
        Ok(capabilities)
    }

    fn verify_source(&self, cfg: &AgentConfig, socket: &Path, thread: &str) -> Result<AttachSpec> {
        if cfg.mode != ProfileMode::Custom {
            return Err(profile_error("Select Custom to inherit an existing Codex conversation's actual permissions."));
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
        Ok(AttachSpec {
            agent: cfg.clone(),
            source: Source { thread_id: thread.to_owned(), socket, process, profile: None },
        })
    }

    fn start(&self, spec: LaunchSpec) -> Result<LiveSession> {
        let cfg = &spec.agent;
        if cfg.mode == ProfileMode::IrichOnly {
            return Err(profile_error("The exclusive i.rich tool inventory has not been verified."));
        }
        let policy = Policy::new(cfg, Some(&spec.private_state))?;
        policy.verify_workspace(cfg, &spec.runtime_dir)?;
        let mut server = start_server(cfg, &policy, &spec.runtime_dir)?;
        if !server.rpc.logged_in()? {
            return Err(login_required());
        }
        let mut params = json!({
            "cwd": cfg.workspace,
            "ephemeral": false,
            "historyMode": "paginated",
            "serviceName": "irich_bridge",
        });
        if let Some(model) = spec.model {
            params["model"] = json!(model);
        }
        if cfg.mode == ProfileMode::Workspace {
            params["permissions"] = json!(WORKSPACE_PROFILE);
            params["approvalPolicy"] = json!("never");
        }
        let result = server.rpc.request("thread/start", params)?;
        let thread_id = read_thread_id(&result)?.to_owned();
        let profile = policy.effective_profile(cfg, &result, false)?;
        server.rpc.check_queue(&thread_id)?;
        if cfg.mode == ProfileMode::Workspace {
            let inventory = server.rpc.request("mcpServerStatus/list", json!({"threadId":thread_id,"limit":100}))?;
            if !inventory["data"].as_array().is_some_and(Vec::is_empty)
                || !inventory["nextCursor"].is_null()
            {
                return Err(profile_error("Workspace exposes an unverified MCP tool inventory."));
            }
        }

        // Naming materializes the otherwise empty rollout so another client can resume it.
        server.rpc.request("thread/name/set", json!({"threadId":thread_id,"name":"i.rich conversation"}))?;
        let locator = format!("unix://{}", server.socket.locator.display());
        let mut tui = policy.command(cfg);
        tui.args(["--remote", &locator, "resume", &thread_id]);
        let (terminal, child) = TerminalTarget::start(&spec.runtime_dir, "irich", &tui)?;
        let source = Source {
            thread_id,
            socket: server.socket.clone(),
            process: server.process.clone(),
            profile: Some(profile),
        };
        let Server { rpc, mut child, .. } = server;
        let processes = OwnedProcesses {
            app: child.take().expect("an opened server owns its child"),
            terminal,
            tui: child_process(child, child), // replaced below during implementation
        };
        Ok(run_adapter(rpc, source, Some(processes)))
    }

    fn connect(&self, mut spec: AttachSpec) -> Result<LiveSession> {
        if spec.agent.mode != ProfileMode::Custom {
            return Err(profile_error("Existing Codex conversations retain their Custom permissions."));
        }
        let source = &mut spec.source;
        let (mut rpc, _) = Rpc::open(&source.socket, Some(&source.process))?;
        rpc.check_home(configured_home(&spec.agent).as_deref())?;
        rpc.require_loaded(&source.thread_id, true)?;
        if !rpc.logged_in()? {
            return Err(login_required());
        }
        rpc.check_queue(&source.thread_id)?;
        let response = rpc.request("thread/resume", json!({
            "threadId": source.thread_id,
            "excludeTurns": true,
        }))?;
        if read_thread_id(&response)? != source.thread_id {
            return Err(wrong_thread());
        }
        rpc.require_loaded(&source.thread_id, true)?;
        source.profile = Some(Policy::new(&spec.agent, None)?.effective_profile(&spec.agent, &response, true)?);
        Ok(run_adapter(rpc, spec.source, None))
    }
}

fn version(binary: &Path) -> Result<String> {
    let output = Command::new(binary).arg("--version").env_clear().output()
        .map_err(|_| Error::local("Could not check the configured Codex executable."))?;
    let value = String::from_utf8_lossy(&output.stdout);
    value.trim().strip_prefix("codex-cli ")
        .filter(|_| output.status.success())
        .filter(|version| valid_version(version))
        .map(str::to_owned)
        .ok_or_else(|| Error::new(6, "adapter_unavailable", "The configured binary did not report a Codex CLI version."))
}

fn valid_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 64
        && version.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
}

fn configured_home(cfg: &AgentConfig) -> Option<PathBuf> {
    cfg.codex_home.clone().or_else(|| dirs::home_dir().map(|home| {
        let path = home.join(".codex");
        path.canonicalize().unwrap_or(path)
    }))
}

fn validate_thread(thread: &str) -> Result<()> {
    if thread.is_empty() || thread.len() > 128 || thread.bytes().any(|byte| {
        !byte.is_ascii_alphanumeric() && !b"_:-".contains(&byte)
    }) {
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
    Error::new(3, "harness_login_required", "Log in with Codex using the selected local profile.")
}

fn profile_error(message: &str) -> Error {
    Error::new(6, "profile_unverified", message)
}

fn wrong_thread() -> Error {
    Error::new(6, "reconnect_required", "The exact Codex thread is unavailable. Resume it explicitly in the local terminal.")
}

pub(super) fn temp_dir() -> Result<tempfile::TempDir> {
    let tmp = Path::new("/tmp").canonicalize().map_err(|_| Error::local("No local runtime directory is available."))?;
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
    fn new(cfg: &AgentConfig, state: Option<&Path>) -> Result<Self> {
        let home = configured_home(cfg).ok_or_else(|| profile_error("No Codex profile is configured."))?;
        let mut config = Vec::new();
        if cfg.mode == ProfileMode::Workspace {
            let private = cfg.codex_home.as_ref().ok_or_else(|| profile_error(
                "Configure an isolated --codex-home for Workspace.",
            ))?;
            let personal = dirs::home_dir().ok_or_else(|| profile_error("The user's home could not be verified."))?;
            let default = personal.join(".codex");
            let default = default.canonicalize().unwrap_or(default);
            use std::os::unix::fs::MetadataExt;
            let metadata = private.metadata().map_err(|_| profile_error("The Codex home is unavailable."))?;
            if !metadata.is_dir() || metadata.uid() != crate::bridge::terminal::owner_uid()
                || metadata.mode() & 0o077 != 0
                || cfg.workspace.starts_with(private) || private.starts_with(&cfg.workspace)
                || private.starts_with(&default) || default.starts_with(private)
                || state.is_some_and(|state| private.starts_with(state) || state.starts_with(private))
            {
                return Err(profile_error("Workspace requires a separate private Codex home."));
            }

            let mut filesystem = vec![
                (":minimal".to_owned(), "read"),
                (cfg.workspace.to_string_lossy().into_owned(), "write"),
                (private.to_string_lossy().into_owned(), "deny"),
                (default.to_string_lossy().into_owned(), "deny"),
            ];
            if let Some(state) = state {
                filesystem.push((state.to_string_lossy().into_owned(), "deny"));
            }
            let tmp = Path::new("/tmp").canonicalize().map_err(|_| profile_error("Could not resolve local sockets."))?;
            let daemon_sockets = tmp.join(format!("codex-daemon-{}", crate::bridge::terminal::owner_uid()));
            filesystem.push((daemon_sockets.to_string_lossy().into_owned(), "deny"));
            let filesystem = filesystem.into_iter().map(|(key, mode)| format!("{}=\"{mode}\"", json!(key)))
                .collect::<Vec<_>>().join(",");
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
        Ok(Self { home, mode: cfg.mode, config })
    }

    fn command(&self, cfg: &AgentConfig) -> Command {
        let mut command = Command::new(&cfg.binary);
        command.env_clear()
            .env("CODEX_HOME", &self.home)
            .env("HOME", if self.mode == ProfileMode::Custom {
                dirs::home_dir().unwrap_or_else(|| self.home.clone())
            } else {
                self.home.clone()
            })
            .env("PATH", std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()))
            .env("TERM", "xterm-256color")
            .env("LANG", "en_US.UTF-8")
            .current_dir(&cfg.workspace);
        for config in &self.config {
            command.arg("-c").arg(config);
        }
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
        if !status.success() || std::fs::read(inside.path()).ok().as_deref() != Some(b"x")
            || outside.path().metadata().map(|meta| meta.len()).ok() != Some(0)
        {
            return Err(profile_error("Codex could not enforce the Workspace filesystem restrictions."));
        }
        Ok(())
    }

    fn effective_profile(&self, cfg: &AgentConfig, result: &Value, inherited: bool) -> Result<EffectiveProfile> {
        let sandbox = result["sandbox"]["type"].as_str().filter(|value| {
            matches!(*value, "readOnly" | "workspaceWrite" | "dangerFullAccess" | "externalSandbox")
        }).ok_or_else(|| profile_error("Codex did not report its effective sandbox."))?;
        let approval = result["approvalPolicy"].as_str().unwrap_or("configured");
        let model = result["model"].as_str().filter(|value| !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control))
            .ok_or_else(|| profile_error("Codex did not report its effective model."))?;
        if self.mode == ProfileMode::Workspace {
            let cwd = result["cwd"].as_str().and_then(|path| Path::new(path).canonicalize().ok());
            let roots = result["runtimeWorkspaceRoots"].as_array().filter(|roots| roots.len() == 1)
                .and_then(|roots| roots[0].as_str())
                .and_then(|path| Path::new(path).canonicalize().ok());
            if result["activePermissionProfile"]["id"] != WORKSPACE_PROFILE
                || sandbox != "workspaceWrite"
                || result["sandbox"]["networkAccess"] != false
                || cwd.as_ref() != Some(&cfg.workspace)
                || roots.as_ref() != Some(&cfg.workspace)
                || approval != "never"
            {
                return Err(profile_error("Codex did not confirm the Workspace sandbox and approval settings."));
            }
        }
        Ok(EffectiveProfile {
            mode: self.mode, inherited, sandbox: sandbox.into(),
            approval_policy: approval.into(), model: model.into(),
        })
    }
}

struct Server {
    rpc: Rpc,
    socket: SocketIdentity,
    process: ProcessIdentity,
    child: Option<KillOnDrop>,
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn start_server(cfg: &AgentConfig, policy: &Policy, directory: &Path) -> Result<Server> {
    let path = directory.join("codex.sock");
    let locator = format!("unix://{}", path.display());
    let mut command = policy.command(cfg);
    let mut child = KillOnDrop(command.args(["app-server", "--listen", &locator])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map_err(|_| Error::local("Could not start the local Codex App Server."))?);
    let process = ProcessIdentity::read(child.0.id())?;
    let deadline = Instant::now() + CALL_TIMEOUT;
    loop {
        if let Ok(socket) = SocketIdentity::read(&path)
            && let Ok((rpc, _)) = Rpc::open(&socket, Some(&process))
        {
            rpc.check_home(Some(&policy.home))?;
            return Ok(Server { rpc, socket, process, child: Some(child) });
        }
        if Instant::now() >= deadline || child.0.try_wait().ok().flatten().is_some() {
            return Err(Error::new(6, "adapter_unavailable", "Codex did not start a verified Unix App Server."));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

struct Rpc {
    socket: WebSocket<UnixStream>,
    next_id: u64,
    version: String,
    home: PathBuf,
}

impl Rpc {
    fn open(socket: &SocketIdentity, process: Option<&ProcessIdentity>) -> Result<(Self, ProcessIdentity)> {
        let (stream, peer) = socket.connect(process)?;
        stream.set_read_timeout(Some(CALL_TIMEOUT)).map_err(|_| unavailable())?;
        stream.set_write_timeout(Some(CALL_TIMEOUT)).map_err(|_| unavailable())?;
        let settings = WebSocketConfig::default()
            .max_message_size(Some(1024 * 1024)).max_frame_size(Some(1024 * 1024));
        let (socket, _) = client_with_config("ws://localhost/", stream, Some(settings))
            .map_err(|_| unavailable())?;
        socket.get_ref().set_read_timeout(Some(READ_TIMEOUT)).map_err(|_| unavailable())?;
        let mut rpc = Self { socket, next_id: 1, version: String::new(), home: PathBuf::new() };
        let response = rpc.request("initialize", json!({
            "clientInfo":{"name":"irich-bridge","version":env!("CARGO_PKG_VERSION")},
            "capabilities":{"experimentalApi":true},
        }))?;
        rpc.version = response["userAgent"].as_str().and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.strip_prefix("irich-bridge/"))
            .filter(|value| valid_version(value)).ok_or_else(unavailable)?.to_owned();
        rpc.home = response["codexHome"].as_str().map(PathBuf::from).ok_or_else(unavailable)?;
        rpc.write(json!({"method":"initialized"}))?;
        Ok((rpc, peer))
    }

    fn check_home(&self, expected: Option<&Path>) -> Result<()> {
        let home = self.home.canonicalize().unwrap_or_else(|_| self.home.clone());
        if !home.is_absolute() || Some(home.as_path()) != expected {
            return Err(profile_error("The App Server belongs to a different local Codex profile."));
        }
        Ok(())
    }

    fn logged_in(&mut self) -> Result<bool> {
        let account = self.request("account/read", json!({"refreshToken": false}))?;
        let requires_auth = account["requiresOpenaiAuth"].as_bool().ok_or_else(unavailable)?;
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
        let result = self.request("thread/read", json!({"threadId":thread,"includeTurns":false}))?;
        if read_thread_id(&result)? != thread || result["thread"]["ephemeral"] != false {
            return Err(wrong_thread());
        }
        if idle && result["thread"]["status"]["type"] != "idle" {
            return Err(Error::new(6, "session_busy", "The selected Codex thread is busy."));
        }
        Ok(())
    }

    fn check_queue(&mut self, thread: &str) -> Result<()> {
        let result = self.request("thread/queue/list", json!({"threadId":thread,"limit":1}))
            .map_err(|_| Error::new(6, "adapter_unavailable", "Codex did not verify its atomic start-if-idle queue."))?;
        if result["data"].as_array().is_none() {
            return Err(unavailable());
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.request_with(method, params, |_| {})
    }

    fn request_with(&mut self, method: &str, params: Value, mut observe: impl FnMut(Value)) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.write(json!({"id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        while Instant::now() < deadline {
            let Some(message) = self.message()? else { continue };
            if message.get("method").is_some() {
                observe(message);
            } else if message["id"] == id {
                return message.get("result").filter(|_| message.get("error").is_none()).cloned()
                    .ok_or_else(|| Error::new(6, "codex_request_rejected", format!("Codex rejected {method}.")));
            }
        }
        Err(unavailable())
    }

    fn write(&mut self, value: Value) -> Result<()> {
        self.socket.send(Message::text(value.to_string())).map_err(|_| unavailable())
    }

    fn message(&mut self) -> Result<Option<Value>> {
        match self.socket.read() {
            Ok(Message::Text(text)) => serde_json::from_str(&text).map(Some).map_err(|_| unavailable()),
            Ok(Message::Close(_)) => Err(unavailable()),
            Ok(Message::Ping(_)) => { self.socket.flush().map_err(|_| unavailable())?; Ok(None) }
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(error)) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => Ok(None),
            Err(_) => Err(unavailable()),
        }
    }
}

fn unavailable() -> Error {
    Error::new(6, "reconnect_required", "The verified Codex App Server connection is unavailable.")
}
