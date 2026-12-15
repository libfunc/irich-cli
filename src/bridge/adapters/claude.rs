use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{
    Adapter, AdapterCommand, AdapterEvent, AgentConfig, AttachSpec, Capabilities, EffectiveProfile,
    LaunchSpec, LiveSession, McpAccess, Source, TerminalTarget, TurnStatus,
};
use crate::{
    api::{Error, Result},
    bridge::{
        channel::{self, Action, ChannelConfig, Reply},
        claude_workspace,
        config::{Harness, ProfileMode},
        journal,
        terminal::{ProcessIdentity, SocketIdentity, owner_uid},
    },
};

pub(super) struct Claude;

impl Adapter for Claude {
    fn probe(&self, cfg: &AgentConfig) -> Result<Capabilities> {
        let version = version(cfg)?;
        let mut result = Capabilities {
            version: Some(version.clone()),
            terminal: TerminalTarget::available(),
            custom_mcp: (cfg.mode == ProfileMode::Custom).then_some(McpAccess::Unknown),
            ..Capabilities::default()
        };
        if version != channel::HARNESS_VERSION {
            result
                .issues
                .push("This Claude Code release has no verified Channels contract.".into());
            return Ok(result);
        }
        result.protocol = Some("claude-channel-stdio".into());
        if cfg.mode == ProfileMode::Custom {
            let profile = effective_profile(cfg, false);
            result.custom_access = Some(profile.local_access());
            result.custom_mcp = profile.mcp;
        }
        if let Ok(home) = home(cfg) {
            result.login = Some(logged_in(cfg, home));
        } else {
            result
                .issues
                .push("Select a private --claude-home for this agent.".into());
        }
        if let Err(error) = require_profile(cfg) {
            result.issues.push(error.message().to_owned());
        } else if cfg.mode == ProfileMode::Workspace {
            result.issues.push("Workspace checks the effective native file and shell restrictions before interactive startup.".into());
        }
        result.issues.push(match selection(cfg) {
            Ok(Selection::Development) => "Development channel explicitly enabled. Confirm its activation in the local terminal.".into(),
            Ok(Selection::Approved(_)) => "The selected channel plugin is checked for native approval at interactive startup.".into(),
            Err(error) => error.message().to_owned(),
        });
        if result.login == Some(true)
            && result.terminal
            && require_profile(cfg).is_ok()
            && selection(cfg).is_ok()
        {
            result.new = true;
            result.attach_live = cfg.mode == ProfileMode::Custom;
            result.resume_same = cfg.mode == ProfileMode::Custom;
            result.correlate_turns = true;
            result.profiles.push(cfg.mode);
        }
        result.issues.push(
            "Claude Code approvals and interrupt are available in the local terminal.".into(),
        );
        Ok(result)
    }

    fn verify_source(&self, cfg: &AgentConfig, path: &Path, thread: &str) -> Result<AttachSpec> {
        validate_id(thread)?;
        let mut endpoint = Endpoint::open(cfg, path, None, thread)?;
        endpoint.inspect()?;
        endpoint.source.profile = Some(effective_profile(cfg, true));
        Ok(AttachSpec {
            agent: cfg.clone(),
            source: endpoint.source,
        })
    }

    fn start(&self, spec: LaunchSpec<'_>) -> Result<LiveSession> {
        let resumed = spec.resume_thread.is_some();
        let id = match spec.resume_thread.as_ref() {
            Some(id) => {
                validate_id(id)?;
                id.clone()
            }
            None => uuid()?,
        };
        let command = prepare(
            &spec.agent,
            &spec.runtime_dir,
            &spec.private_state,
            &id,
            resumed,
            spec.model.as_deref(),
            spec.tools.as_ref().map(|scope| scope.root.as_path()),
        )?;
        let (terminal, mut child) =
            TerminalTarget::start(&spec.runtime_dir, "irich-claude", &command)?;
        let result = (|| {
            (spec.terminal_ready)(&terminal)?;
            let deadline = Instant::now()
                + Duration::from_secs(if spec.agent.claude_development_channel {
                    180
                } else {
                    45
                });
            let socket = spec.runtime_dir.join(channel::SOCKET);
            while terminal.is_live() && Instant::now() < deadline {
                if let Ok(mut endpoint) = Endpoint::open(&spec.agent, &socket, None, &id)
                    && endpoint.inspect().is_ok()
                {
                    endpoint.source.profile = Some(effective_profile(&spec.agent, false));
                    return Ok(endpoint);
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(Error::new(
                6,
                "channel_unavailable",
                "Claude Code did not confirm the exact session and channel. Check Channel access and local prompts.",
            ))
        })();
        match result {
            Ok(endpoint) => Ok(run(
                endpoint,
                Some(OwnedTerminal {
                    terminal,
                    child: Some(child),
                }),
            )),
            Err(error) => {
                if terminal.stop_owned(&mut child).is_ok() {
                    return Err(error);
                }
                Err(Error::local(
                    "Claude Code startup failed and its terminal exit could not be confirmed.",
                ))
            }
        }
    }

    fn connect(&self, spec: AttachSpec) -> Result<LiveSession> {
        if spec
            .source
            .profile
            .as_ref()
            .is_some_and(|offered| !offered.matches_offer(&effective_profile(&spec.agent, true)))
        {
            return Err(Error::new(
                6,
                "profile_changed",
                "The local conversation settings changed. Share it again.",
            ));
        }
        self.recover(spec, None, false)
    }

    fn recover(
        &self,
        spec: AttachSpec,
        terminal: Option<TerminalTarget>,
        managed: bool,
    ) -> Result<LiveSession> {
        let source = &spec.source;
        let mut endpoint = Endpoint::open(
            &spec.agent,
            &source.socket.locator,
            Some(source),
            &source.thread_id,
        )?;
        endpoint.inspect()?;
        if !matches!(endpoint.call(Action::Detach)?, Reply::Detached) {
            return Err(channel::unavailable());
        }
        if source
            .profile
            .as_ref()
            .is_none_or(|profile| profile.mode != spec.agent.mode || profile.inherited == managed)
        {
            return Err(channel::unavailable());
        }
        endpoint.source.profile = source.profile.clone();
        let owned = if managed {
            Some(OwnedTerminal {
                terminal: terminal
                    .filter(TerminalTarget::is_live)
                    .ok_or_else(channel::unavailable)?,
                child: None,
            })
        } else {
            None
        };
        Ok(run(endpoint, owned))
    }
}

struct Endpoint {
    source: Source,
    cfg: ChannelConfig,
}

impl Endpoint {
    fn open(
        cfg: &AgentConfig,
        path: &Path,
        expected: Option<&Source>,
        thread: &str,
    ) -> Result<Self> {
        if cfg.harness != Harness::ClaudeCode {
            return Err(channel::unavailable());
        }
        require_profile(cfg)?;
        let socket = SocketIdentity::read(path)?;
        if expected.is_some_and(|old| old.socket != socket || old.thread_id != thread)
            || socket.path.file_name().and_then(|name| name.to_str()) != Some(channel::SOCKET)
        {
            return Err(channel::unavailable());
        }
        let directory = socket.path.parent().ok_or_else(channel::unavailable)?;
        let channel: ChannelConfig = journal::read_optional(&directory.join(channel::SETTINGS))?
            .ok_or_else(channel::unavailable)?;
        if channel.version != journal::VERSION
            || channel.thread_id != thread
            || channel.agent_id != cfg.id
            || channel.profile_revision != cfg.revision
            || channel.profile != cfg.mode
            || channel.workspace != cfg.workspace
            || channel.claude_home != home(cfg)?
            || channel.development != cfg.claude_development_channel
            || channel.server_name != selection(cfg)?.server_name()
            || channel.workspace_scope.is_some() != (cfg.mode == ProfileMode::Workspace)
        {
            return Err(channel::unavailable());
        }
        let (_, process) = socket.connect(expected.map(|old| &old.process))?;
        Ok(Self {
            source: Source {
                thread_id: thread.to_owned(),
                socket,
                process,
                profile: None,
                tools: None,
            },
            cfg: channel,
        })
    }

    fn call(&self, action: Action) -> Result<Reply> {
        let (stream, _) = self.source.socket.connect(Some(&self.source.process))?;
        channel::call(stream, &self.cfg, action)
    }

    fn inspect(&mut self) -> Result<()> {
        if let Reply::Ready { harness } = self.call(Action::Inspect)?
            && harness.is_live()
            && harness.uid == owner_uid()
        {
            return Ok(());
        }
        Err(channel::unavailable())
    }
}

struct OwnedTerminal {
    terminal: TerminalTarget,
    child: Option<Child>,
}

impl OwnedTerminal {
    fn stop(&mut self) -> Result<()> {
        match &mut self.child {
            Some(child) => self.terminal.stop_owned(child),
            None => self.terminal.stop_recovered(),
        }
    }
}

fn run(endpoint: Endpoint, mut owned: Option<OwnedTerminal>) -> LiveSession {
    let (commands, incoming) = mpsc::sync_channel(8);
    let (outgoing, events) = mpsc::sync_channel(16);
    let (native_link, operational) = mpsc::channel();
    let source = endpoint.source.clone();
    let terminal = owned.as_ref().map(|owner| owner.terminal.clone());
    thread::spawn(move || {
        let mut active = None::<(String, Option<String>)>;
        let mut channel_lost = false;
        let mut native_link = Some(native_link);
        loop {
            match incoming.recv_timeout(Duration::from_millis(50)) {
                Ok(AdapterCommand::Disconnect) => {
                    let _ = endpoint.call(Action::Detach);
                    break;
                }
                Ok(AdapterCommand::Stop) if owned.is_some() => {
                    let _ = endpoint.call(Action::Detach);
                    let owner = owned.as_mut().expect("a managed terminal");
                    match owner.stop() {
                        Ok(()) => {
                            let _ = outgoing.send(AdapterEvent::Stopped);
                            break;
                        }
                        Err(error) => {
                            let _ = outgoing.send(AdapterEvent::StopFailed {
                                reason: error.message().to_owned(),
                            });
                        }
                    }
                }
                Ok(AdapterCommand::Send { command_id, text })
                    if !channel_lost && active.is_none() =>
                {
                    match endpoint.call(Action::Deliver {
                        command_id: command_id.clone(),
                        text,
                    }) {
                        Ok(Reply::Queued) => active = Some((command_id, None)),
                        Ok(Reply::Busy) => {
                            let _ = outgoing.send(AdapterEvent::Busy);
                        }
                        Ok(Reply::Rejected) => {
                            let _ = outgoing.send(AdapterEvent::Rejected);
                        }
                        _ => {
                            native_link.take();
                            let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                            channel_lost = true;
                        }
                    }
                }
                Ok(AdapterCommand::Send { .. }) => {
                    let _ = outgoing.send(if channel_lost {
                        AdapterEvent::OutcomeUnknown
                    } else {
                        AdapterEvent::Busy
                    });
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if !channel_lost && let Some((command, confirmed)) = &mut active {
                match endpoint.call(Action::Poll {
                    command_id: command.clone(),
                }) {
                    Ok(Reply::Waiting) => {}
                    Ok(Reply::Started { reply_id }) if confirmed.is_none() => {
                        *confirmed = Some(reply_id.clone());
                        let _ = outgoing.send(AdapterEvent::Started { turn_id: reply_id });
                    }
                    Ok(Reply::Started { reply_id }) if confirmed.as_deref() == Some(&reply_id) => {}
                    Ok(Reply::Completed { reply_id, text })
                        if confirmed.as_ref().is_none_or(|id| id == &reply_id) =>
                    {
                        if confirmed.is_none() {
                            let _ = outgoing.send(AdapterEvent::Started {
                                turn_id: reply_id.clone(),
                            });
                        }
                        let command_id = command.clone();
                        let _ = outgoing.send(AdapterEvent::Finished {
                            turn_id: reply_id.clone(),
                            text,
                            status: TurnStatus::Completed,
                            local_command: None,
                        });
                        let _ = endpoint.call(Action::Finish {
                            command_id,
                            reply_id,
                        });
                        active = None;
                    }
                    Ok(Reply::OutcomeUnknown) => {
                        let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                        active = None;
                    }
                    _ => {
                        native_link.take();
                        let _ = outgoing.send(AdapterEvent::OutcomeUnknown);
                        channel_lost = true;
                    }
                }
            } else if !channel_lost && !endpoint.source.process.is_live() {
                channel_lost = true;
            }
            if channel_lost {
                native_link.take();
                let _ = outgoing.send(AdapterEvent::ReconnectRequired {
                    reason: Some("The verified Claude Code channel disconnected.".into()),
                });
                if owned.is_none() {
                    break;
                }
                // Keep the verified terminal available for an explicit Stop.
                match incoming.recv() {
                    Ok(AdapterCommand::Stop) => {
                        match owned.as_mut().expect("a managed terminal").stop() {
                            Ok(()) => {
                                let _ = outgoing.send(AdapterEvent::Stopped);
                                break;
                            }
                            Err(error) => {
                                let _ = outgoing.send(AdapterEvent::StopFailed {
                                    reason: error.message().to_owned(),
                                });
                            }
                        }
                    }
                    Ok(AdapterCommand::Disconnect) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });
    LiveSession {
        source,
        terminal,
        interrupt: false,
        approvals: false,
        commands,
        events,
        operational,
    }
}

fn prepare(
    cfg: &AgentConfig,
    runtime: &Path,
    private_state: &Path,
    thread: &str,
    resumed: bool,
    model: Option<&str>,
    tool_root: Option<&Path>,
) -> Result<Command> {
    if version(cfg)? != channel::HARNESS_VERSION {
        return Err(channel::unavailable());
    }
    require_profile(cfg)?;
    let selection = selection(cfg)?;
    let home = home(cfg)?;
    if !logged_in(cfg, home) {
        return Err(Error::new(
            6,
            "login_required",
            "Sign in with Claude Code in the selected local profile.",
        ));
    }
    if resumed {
        ensure_not_live(home, thread)?;
    }
    let diagnostic = runtime.join(channel::DIAGNOSTIC);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&diagnostic)
        .map_err(|_| Error::local("Could not prepare private Claude channel diagnostics."))?;
    let mut command = base(cfg, home);
    let workspace_scope = if cfg.mode == ProfileMode::Workspace {
        let scope = claude_workspace::Scope::prepare(
            runtime,
            private_state,
            &cfg.workspace,
            home,
            base(cfg, home),
        )?;
        claude_workspace::configure(&mut command, runtime);
        Some(scope)
    } else {
        let settings = runtime.join(claude_workspace::SETTINGS_FILE);
        journal::save(
            &settings,
            &json!({
                "permissions":{"disableBypassPermissionsMode":"disable"}
            }),
        )?;
        command.arg("--settings").arg(settings);
        None
    };
    journal::save(
        &runtime.join(channel::SETTINGS),
        &ChannelConfig {
            version: journal::VERSION,
            authorization: journal::random_token::<32>()?,
            agent_id: cfg.id.clone(),
            profile_revision: cfg.revision,
            claude_home: home.to_owned(),
            workspace: cfg.workspace.clone(),
            thread_id: thread.to_owned(),
            profile: cfg.mode,
            development: cfg.claude_development_channel,
            server_name: selection.server_name(),
            resumed,
            workspace_scope,
            tool_root: tool_root.map(Path::to_owned),
        },
    )?;
    command
        .args([if resumed { "--resume" } else { "--session-id" }, thread])
        .arg("--debug")
        .arg("mcp")
        .arg("--debug-file")
        .arg(diagnostic);
    if let Some(model) = model {
        command.args(["--model", model]);
    }
    match selection {
        Selection::Development => {
            let bridge = std::env::current_exe()
                .map_err(|_| Error::local("Could not resolve the i.rich executable."))?;
            let mcp = runtime.join("mcp.json");
            journal::save(
                &mcp,
                &json!({"mcpServers": { (channel::SERVER): {
                    "type":"stdio", "command":bridge,
                    "args":["bridge", "claude-channel", runtime.to_str().ok_or_else(channel::unavailable)?]
                }}}),
            )?;
            command
                .arg("--mcp-config")
                .arg(mcp)
                .args(["--dangerously-load-development-channels", "server:irich"]);
        }
        Selection::Approved(plugin) => {
            command
                .env("IRICH_CLAUDE_RUNTIME", runtime)
                .args(["--channels", &format!("plugin:{plugin}")]);
        }
    }
    Ok(command)
}

fn require_profile(cfg: &AgentConfig) -> Result<()> {
    let issue = match cfg.mode {
        ProfileMode::Custom => return Ok(()),
        ProfileMode::Workspace if !cfg!(target_os = "macos") => {
            "Claude Code Workspace is qualified only on macOS."
        }
        ProfileMode::Workspace if cfg.claude_development_channel => return Ok(()),
        ProfileMode::Workspace => {
            "Claude Workspace requires an explicitly selected development channel for its restricted MCP configuration."
        }
        ProfileMode::IrichOnly => {
            "The exclusive i.rich tool inventory has not been verified for an interactive Claude Code session."
        }
    };
    Err(Error::new(6, "profile_unavailable", issue))
}

enum Selection<'a> {
    Development,
    Approved(&'a str),
}

impl Selection<'_> {
    fn server_name(&self) -> String {
        match self {
            Self::Development => channel::SERVER.to_owned(),
            Self::Approved(plugin) => {
                let name = plugin.split_once('@').map_or(*plugin, |(name, _)| name);
                format!("plugin:{name}:{}", channel::SERVER)
            }
        }
    }
}

fn selection(cfg: &AgentConfig) -> Result<Selection<'_>> {
    match (
        cfg.claude_development_channel,
        cfg.claude_channel_plugin.as_deref(),
    ) {
        (true, None) => Ok(Selection::Development),
        (false, Some(plugin)) => Ok(Selection::Approved(plugin)),
        _ => Err(Error::new(
            6,
            "channel_approval_required",
            "Select an installed, approved --claude-channel-plugin or explicitly enable local Claude channel development.",
        )),
    }
}

pub(super) fn open_interactive(
    cfg: &AgentConfig,
    resume: &str,
    context: &journal::JournalContext,
    root: &Path,
) -> Result<()> {
    if cfg.harness != Harness::ClaudeCode
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
    {
        return Err(Error::usage(
            "Choose a Claude Code agent and run this command in its local terminal.",
        ));
    }
    validate_id(resume)?;
    if cfg.mode == ProfileMode::Workspace {
        return Err(claude_workspace::unavailable(
            "Choose a new Claude Workspace session to verify its policy from startup.",
        ));
    }
    let runtime = super::runtime_dir()?;
    let mut command = prepare(
        cfg,
        runtime.path(),
        runtime.path(),
        resume,
        true,
        None,
        Some(root),
    )?;
    let socket = runtime.path().join(channel::SOCKET);
    // Print the actual locator before transferring this terminal to Claude.
    // Sharing still verifies the live session and its admitted channel.
    let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    writeln!(io::stderr(), "After the channel starts, share this conversation from another terminal:\nirich --origin {} --profile {} bridge share --agent {} --thread {} --socket {}",
        quote(&context.origin), quote(&context.profile), cfg.alias, resume, quote(&socket.to_string_lossy()),
    ).map_err(|_| Error::local("Could not display the local channel locator."))?;
    let _runtime = runtime.keep();
    Err(Error::local(format!(
        "Could not open Claude Code: {}.",
        command.exec().kind()
    )))
}

fn ensure_not_live(home: &Path, thread: &str) -> Result<()> {
    for file in journal::entries(&home.join("sessions"))? {
        if file.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Some(pid) = file
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        if ProcessIdentity::read(pid).is_ok()
            && channel::native_session(home, pid)?.session_id == thread
        {
            return Err(Error::new(
                6,
                "session_busy",
                "Exit the current terminal for this Claude Code conversation before resuming it.",
            ));
        }
    }
    Ok(())
}

fn effective_profile(cfg: &AgentConfig, inherited: bool) -> EffectiveProfile {
    EffectiveProfile {
        mode: cfg.mode,
        inherited,
        sandbox: if cfg.mode == ProfileMode::Workspace {
            "workspace_read_write"
        } else {
            "locally_configured"
        }
        .into(),
        approval_policy: "local_terminal".into(),
        model: if inherited { None } else { cfg.model.clone() }
            .unwrap_or_else(|| "locally_configured".into()),
        mcp: (cfg.mode == ProfileMode::Custom).then(|| configured_mcp(cfg)),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpSettings {
    #[serde(default)]
    mcp_servers: HashMap<String, McpServer>,
}

// Capture only the existence of a definition. serde discards its contents.
#[derive(Deserialize)]
struct McpServer {}

#[derive(Deserialize)]
struct ClaudeSettings {
    #[serde(flatten)]
    user: McpSettings,
    #[serde(default)]
    projects: HashMap<String, McpSettings>,
}

fn configured_mcp(cfg: &AgentConfig) -> McpAccess {
    let Ok(home) = home(cfg) else {
        return McpAccess::Unknown;
    };
    let user = read_settings::<ClaudeSettings>(&home.join(".claude.json"));
    let workspace = cfg.workspace.to_str();
    let declared = user.is_some_and(|user| {
        !user.user.mcp_servers.is_empty()
            || workspace
                .and_then(|key| user.projects.get(key))
                .is_some_and(|project| !project.mcp_servers.is_empty())
    }) || read_settings::<McpSettings>(&cfg.workspace.join(".mcp.json"))
        .is_some_and(|project| !project.mcp_servers.is_empty());
    if declared {
        McpAccess::Configuration {
            servers_configured: true,
        }
    } else {
        // The channel cannot inspect the live MCP inventory or resolve policy/plugin overlays.
        McpAccess::Unknown
    }
}

fn read_settings<T: DeserializeOwned>(path: &Path) -> Option<T> {
    const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
    let file = channel::safe_file(path).ok()?;
    (file.metadata().ok()?.len() <= MAX_SETTINGS_BYTES).then_some(())?;
    serde_json::from_reader(file.take(MAX_SETTINGS_BYTES + 1)).ok()
}

fn home(cfg: &AgentConfig) -> Result<&Path> {
    let path = cfg
        .claude_home
        .as_deref()
        .ok_or_else(|| Error::usage("Configure --claude-home for this Claude Code agent."))?;
    let metadata = fs::symlink_metadata(path).map_err(|_| channel::unavailable())?;
    if !metadata.is_dir()
        || metadata.uid() != owner_uid()
        || metadata.mode() & 0o077 != 0
        || cfg.workspace.starts_with(path)
        || path.starts_with(&cfg.workspace)
    {
        return Err(Error::usage(
            "Choose a private Claude Code configuration directory outside the workspace.",
        ));
    }
    Ok(path)
}

fn version(cfg: &AgentConfig) -> Result<String> {
    let output = Command::new(&cfg.binary)
        .arg("--version")
        .env_clear()
        .output()
        .map_err(|_| channel::unavailable())?;
    let version = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|value| value.trim().strip_suffix(" (Claude Code)"))
        .filter(|value| {
            output.status.success() && value.len() <= 32 && !value.chars().any(char::is_control)
        })
        .ok_or_else(channel::unavailable)?;
    Ok(version.to_owned())
}

fn logged_in(cfg: &AgentConfig, home: &Path) -> bool {
    base(cfg, home)
        .args(["auth", "status", "--json"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| serde_json::from_slice::<Value>(&output.stdout).ok())
        .is_some_and(|status| status["loggedIn"] == true && status["apiProvider"] == "firstParty")
}

fn base(cfg: &AgentConfig, home: &Path) -> Command {
    let mut command = Command::new(&cfg.binary);
    command
        .env_clear()
        .env("CLAUDE_CONFIG_DIR", home)
        .current_dir(&cfg.workspace);
    for key in [
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
        "COLORTERM",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

fn validate_id(id: &str) -> Result<()> {
    if valid_id(id) {
        Ok(())
    } else {
        Err(Error::usage("Specify the exact Claude Code session UUID."))
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn uuid() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::local("Could not generate a Claude Code session ID."))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = String::with_capacity(36);
    use std::fmt::Write;
    for (index, byte) in bytes.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        write!(id, "{byte:02x}").expect("writing into a String");
    }
    Ok(id)
}
