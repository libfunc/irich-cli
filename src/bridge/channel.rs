//! Claude's stdio MCP endpoint and its private, per-process control socket.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{
    claude_workspace,
    config::ProfileMode,
    journal,
    session::MAX_LOCAL_TURN,
    terminal::{ProcessIdentity, owner_uid},
    tools,
};
use crate::api::{Error, Result};

pub const SERVER: &str = "irich";
pub const HARNESS_VERSION: &str = "2.1.331";
pub const SOCKET: &str = "channel.sock";
pub const SETTINGS: &str = "channel.json";
pub const DIAGNOSTIC: &str = "claude-startup.log";
const FRAME: u64 = 2 * 1024 * 1024;
const MAX_REPLY: usize = 256 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_millis(750);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(90);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChannelConfig {
    pub version: u16,
    pub authorization: String,
    pub agent_id: String,
    pub profile_revision: u64,
    pub claude_home: PathBuf,
    pub workspace: PathBuf,
    pub thread_id: String,
    pub profile: ProfileMode,
    pub development: bool,
    pub server_name: String,
    pub resumed: bool,
    #[serde(default)]
    pub workspace_scope: Option<claude_workspace::Scope>,
    #[serde(default)]
    pub tool_root: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NativeSession {
    pub pid: u32,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub version: String,
    pub kind: String,
    pub cwd: PathBuf,
    pub status: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Inspect,
    Deliver {
        command_id: String,
        text: String,
    },
    Poll {
        command_id: String,
    },
    Finish {
        command_id: String,
        reply_id: String,
    },
    Detach,
}

#[derive(Deserialize, Serialize)]
pub struct Request {
    pub authorization: String,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Ready { harness: ProcessIdentity },
    Unavailable,
    Queued,
    Busy,
    Rejected,
    Waiting,
    Started { reply_id: String },
    Completed { reply_id: String, text: String },
    OutcomeUnknown,
    Detached,
}

pub fn call(mut stream: UnixStream, cfg: &ChannelConfig, action: Action) -> Result<Reply> {
    configure(&stream)?;
    let deliver = matches!(action, Action::Deliver { .. });
    let request = Request {
        authorization: cfg.authorization.clone(),
        action,
    };
    let Some(bytes) = encode_frame(&request)? else {
        return if deliver {
            Ok(Reply::Rejected)
        } else {
            Err(unavailable())
        };
    };
    write_encoded(&mut stream, &bytes)?;
    read_frame(&mut BufReader::new(stream))?.ok_or_else(unavailable)
}

pub fn serve(directory: &Path) -> Result<()> {
    journal::private_dir(directory)?;
    let cfg = journal::read_optional::<ChannelConfig>(&directory.join(SETTINGS))?
        .filter(|cfg| cfg.version == journal::VERSION)
        .ok_or_else(unavailable)?;
    // SAFETY: getppid has no arguments and returns the current parent PID.
    let parent = ProcessIdentity::read(unsafe { libc::getppid() } as u32)?;
    if parent.uid != owner_uid() {
        return Err(unavailable());
    }
    let socket = directory.join(SOCKET);
    let listener = UnixListener::bind(&socket).map_err(|_| unavailable())?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).map_err(|_| unavailable())?;
    listener.set_nonblocking(true).map_err(|_| unavailable())?;

    let (send, receive) = mpsc::sync_channel(8);
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        while let Ok(Some(message)) = read_frame::<Value>(&mut input) {
            if send.send(message).is_err() {
                break;
            }
        }
    });

    let mut output = io::stdout().lock();
    let mut state = ChannelState::default();
    let (results, replies) = mpsc::channel::<(Value, Option<String>, Value)>();
    while parent.is_live() {
        match receive.try_recv() {
            Ok(message) => state.mcp(message, &mut output, &cfg, &results)?,
            Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            Err(mpsc::TryRecvError::Empty) => {}
        }
        for (id, nonce, value) in replies.try_iter() {
            state.pending_tools = state.pending_tools.saturating_sub(1);
            let value = if match (&state.current, &nonce) {
                (Some(current), Some(nonce)) => {
                    &current.reply_id == nonce && current.answer.is_none()
                }
                (None, None) => true,
                _ => false,
            } {
                value
            } else {
                tools::tool_error("grant_changed")
            };
            let result = tool_result(&value.to_string(), value.get("error").is_some());
            write_frame(
                &mut output,
                &json!({"jsonrpc":"2.0","id":id,"result":result}),
            )?;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = state.client(stream, &cfg, directory, &parent, &mut output);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => return Err(unavailable()),
        }
    }
    Ok(())
}

#[derive(Default)]
struct ChannelState {
    initialized: bool,
    discovered: bool,
    current: Option<RemoteRequest>,
    admission: Admission,
    pending_tools: usize,
}

struct RemoteRequest {
    command_id: String,
    reply_id: String,
    deadline: Instant,
    accepted: bool,
    answer: Option<String>,
}

impl ChannelState {
    fn mcp(
        &mut self,
        message: Value,
        output: &mut impl Write,
        cfg: &ChannelConfig,
        results: &mpsc::Sender<(Value, Option<String>, Value)>,
    ) -> Result<()> {
        let id = &message["id"];
        let params = &message["params"];
        if message["jsonrpc"] != "2.0" {
            return Err(unavailable());
        }
        let result = match message["method"].as_str() {
            Some("initialize") if !self.initialized && !id.is_null() => {
                if params["clientInfo"]["name"] != "claude-code"
                    || params["clientInfo"]["version"] != HARNESS_VERSION
                {
                    return Err(unavailable());
                }
                json!({
                    "protocolVersion": "2025-11-25",
                    "serverInfo": {"name": SERVER, "version": env!("CARGO_PKG_VERSION")},
                    "capabilities": {"experimental": {"claude/channel": {}}, "tools": {}},
                    "instructions": "Only for a channel message from irich: acknowledge its reply_id before any work, pass that reply_id to i.rich tools, then reply once with the same reply_id. For a local terminal message omit reply_id and use only listed i.rich tools. A local turn cannot operate a website tab."
                })
            }
            Some("notifications/initialized") => {
                self.initialized = true;
                return Ok(());
            }
            Some("tools/list") if self.initialized => {
                self.discovered = true;
                let mut available = vec![
                    tool(
                        "acknowledge",
                        "Acknowledge the current irich channel request.",
                        false,
                    ),
                    tool("reply", "Reply to the current irich channel request.", true),
                ];
                if cfg.tool_root.is_some() {
                    available.extend(tools::definitions().into_iter().map(|mut tool| {
                        tool["inputSchema"]["properties"]["reply_id"] = json!({"type":"string"});
                        tool
                    }));
                }
                json!({"tools":available})
            }
            Some("tools/call") if self.discovered => {
                let name = params["name"].as_str().unwrap_or_default();
                if name.starts_with("irich_") {
                    if self.dispatch_tool(id, params, cfg, results) {
                        return Ok(());
                    }
                    tool_result("No matching active channel request.", true)
                } else {
                    self.tool_call(params)
                }
            }
            Some("ping") => json!({}),
            // Claude's permission relay has no turn identity or resolution evidence.
            // Leave those prompts in the native terminal, including when a turn is active.
            _ if id.is_null() => return Ok(()),
            _ => {
                return write_frame(
                    output,
                    &json!({
                        "jsonrpc":"2.0", "id": id, "error":{"code":-32601,"message":"Method unavailable"}
                    }),
                );
            }
        };
        write_frame(output, &json!({"jsonrpc":"2.0", "id": id, "result":result}))
    }

    fn dispatch_tool(
        &mut self,
        id: &Value,
        params: &Value,
        cfg: &ChannelConfig,
        results: &mpsc::Sender<(Value, Option<String>, Value)>,
    ) -> bool {
        let Some(root) = &cfg.tool_root else {
            return false;
        };
        let current = match &self.current {
            Some(request)
                if params["arguments"]["reply_id"] == request.reply_id
                    && request.accepted
                    && request.answer.is_none()
                    && Instant::now() < request.deadline =>
            {
                Some(request)
            }
            None if params["arguments"].get("reply_id").is_none() => None,
            _ => return false,
        };
        if self.pending_tools >= 8 || id.is_null() {
            return false;
        }
        let Some(mut args) = params["arguments"].as_object().cloned() else {
            return false;
        };
        args.remove("reply_id");
        self.pending_tools += 1;
        let correlation = current.map(|request| request.reply_id.clone());
        let proof = tools::Proof::Claude {
            thread: cfg.thread_id.clone(),
            command: current.map(|request| request.command_id.clone()),
        };
        let root = root.clone();
        let id = id.clone();
        let name = params["name"].as_str().unwrap_or_default().to_owned();
        let results = results.clone();
        thread::spawn(move || {
            let response = tools::invoke(&root, proof, &name, Value::Object(args))
                .unwrap_or_else(|error| tools::tool_error(error.code()));
            let _ = results.send((id, correlation, response));
        });
        true
    }

    fn tool_call(&mut self, params: &Value) -> Value {
        let arguments = &params["arguments"];
        let Some(request) = self.current.as_mut().filter(|request| {
            arguments["reply_id"] == request.reply_id
                && request.answer.is_none()
                && Instant::now() < request.deadline
        }) else {
            return tool_result("No matching active channel request.", true);
        };
        match params["name"].as_str() {
            Some("acknowledge") if !request.accepted => {
                request.accepted = true;
                request.deadline = Instant::now() + REPLY_TIMEOUT;
                tool_result("Channel request acknowledged.", false)
            }
            Some("reply") => {
                let Some(text) = arguments["text"]
                    .as_str()
                    .filter(|text| !text.trim().is_empty() && text.len() <= MAX_REPLY)
                else {
                    return tool_result("Provide a nonempty reply within the size limit.", true);
                };
                request.accepted = true;
                request.answer = Some(text.to_owned());
                request.deadline = Instant::now() + REPLY_TIMEOUT;
                tool_result("Channel reply recorded.", false)
            }
            _ => tool_result("No matching channel action.", true),
        }
    }

    fn client(
        &mut self,
        mut stream: UnixStream,
        cfg: &ChannelConfig,
        directory: &Path,
        parent: &ProcessIdentity,
        output: &mut impl Write,
    ) -> Result<()> {
        ProcessIdentity::peer(&stream)?;
        configure(&stream)?;
        let request =
            read_frame::<Request>(&mut BufReader::new(&mut stream))?.ok_or_else(unavailable)?;
        let expired = self
            .current
            .as_ref()
            .is_some_and(|r| Instant::now() >= r.deadline);
        if expired {
            self.current = None;
        }
        let reply = if request.authorization != cfg.authorization {
            Reply::Unavailable
        } else if matches!(request.action, Action::Detach) {
            self.current = None;
            Reply::Detached
        } else if !self.initialized || !self.discovered || !self.admission.confirm(directory, cfg) {
            Reply::Unavailable
        } else if let Ok(native) = native_session(&cfg.claude_home, parent.pid)
            && native.session_id == cfg.thread_id
            && native.cwd.canonicalize().ok().as_ref() == Some(&cfg.workspace)
            && native.kind == "interactive"
            && native.version == HARNESS_VERSION
        {
            match request.action {
                Action::Inspect => Reply::Ready {
                    harness: parent.clone(),
                },
                Action::Deliver { command_id, text } => {
                    // Native busy metadata is a snapshot. If input wins a race, the
                    // channel can queue it; no terminal text is ever attributed.
                    if self.current.is_some() || native.status.as_deref() != Some("idle") {
                        Reply::Busy
                    } else if !journal::valid_id(&command_id)
                        || text.trim().is_empty()
                        || text.len() > MAX_LOCAL_TURN
                    {
                        Reply::Rejected
                    } else {
                        let reply_id = journal::random_id()?;
                        let notification = json!({
                            "jsonrpc":"2.0",
                            "method":"notifications/claude/channel",
                            "params":{"content":text, "meta":{"reply_id":reply_id}}
                        });
                        let Some(bytes) = encode_frame(&notification)? else {
                            return write_frame(&mut stream, &Reply::Rejected);
                        };
                        self.current = Some(RemoteRequest {
                            command_id,
                            reply_id: reply_id.clone(),
                            deadline: Instant::now() + ACCEPT_TIMEOUT,
                            accepted: false,
                            answer: None,
                        });
                        write_encoded(output, &bytes)?;
                        Reply::Queued
                    }
                }
                Action::Poll { command_id } => match self
                    .current
                    .as_ref()
                    .filter(|request| request.command_id == command_id)
                {
                    Some(request) if request.answer.is_some() => Reply::Completed {
                        reply_id: request.reply_id.clone(),
                        text: request.answer.clone().unwrap_or_default(),
                    },
                    Some(request) if request.accepted => Reply::Started {
                        reply_id: request.reply_id.clone(),
                    },
                    Some(_) => Reply::Waiting,
                    None => Reply::OutcomeUnknown,
                },
                Action::Finish {
                    command_id,
                    reply_id,
                } => {
                    if self.current.as_ref().is_some_and(|request| {
                        request.command_id == command_id
                            && request.reply_id == reply_id
                            && request.answer.is_some()
                    }) {
                        self.current = None;
                        Reply::Detached
                    } else {
                        Reply::OutcomeUnknown
                    }
                }
                Action::Detach => unreachable!(),
            }
        } else {
            Reply::Unavailable
        };
        write_frame(&mut stream, &reply)
    }
}

pub fn native_session(home: &Path, pid: u32) -> Result<NativeSession> {
    let file = safe_file(&home.join("sessions").join(format!("{pid}.json")))?;
    let mut bytes = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    let session: NativeSession = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if session.pid != pid {
        return Err(unavailable());
    }
    Ok(session)
}

#[derive(Default)]
struct Admission {
    file_id: Option<(u64, u64)>,
    offset: u64,
    registered: bool,
    workspace_sandbox: bool,
}

impl Admission {
    fn confirm(&mut self, directory: &Path, cfg: &ChannelConfig) -> bool {
        self.read(directory, cfg).unwrap_or(false)
            && (cfg.profile != ProfileMode::Workspace
                || (self.workspace_sandbox
                    && cfg.workspace_scope.as_ref().is_some_and(|scope| {
                        scope.is_current(directory, &cfg.workspace, &cfg.claude_home)
                    })))
    }

    fn read(&mut self, directory: &Path, cfg: &ChannelConfig) -> Result<bool> {
        const MAX_UNCHECKED: u64 = 2 * 1024 * 1024;
        let mut file = safe_file(&directory.join(DIAGNOSTIC))?;
        let metadata = file.metadata().map_err(|_| unavailable())?;
        let file_id = (metadata.dev(), metadata.ino());
        if self.file_id != Some(file_id) || metadata.len() < self.offset {
            *self = Self {
                file_id: Some(file_id),
                ..Self::default()
            };
        }
        let unchecked = metadata.len() - self.offset;
        if unchecked > MAX_UNCHECKED {
            // Admission can be withdrawn. Never trade bounded reads for stale proof.
            self.registered = false;
            self.workspace_sandbox = false;
            self.offset = metadata.len();
            return Ok(false);
        }
        file.seek(SeekFrom::Start(self.offset))
            .map_err(|_| unavailable())?;
        let mut input = BufReader::new(file.take(unchecked));
        let prefix = format!(" [DEBUG] MCP server \"{}\": ", cfg.server_name);
        let workspace_marker = format!(
            "Sandbox: blockReadsOutsideWorkingDirectories: {} stays under an existing denyRead and is not re-opened",
            cfg.workspace.display()
        );
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            let count = input
                .read_until(b'\n', &mut bytes)
                .map_err(|_| unavailable())?;
            if bytes.last() != Some(&b'\n') {
                return Ok(count == 0 && self.registered);
            }
            self.offset += count as u64;
            let line = String::from_utf8_lossy(&bytes);
            let line = line.trim_end();
            if cfg.profile == ProfileMode::Workspace
                && let Some((_, diagnostic)) = line.split_once(" [DEBUG] ")
            {
                if diagnostic == workspace_marker {
                    self.workspace_sandbox = true;
                } else if diagnostic.starts_with("Failed to initialize sandbox:")
                    || diagnostic.starts_with("Sandbox: blockReadsOutsideWorkingDirectories: the relaxed filesystem policy")
                {
                    self.workspace_sandbox = false;
                }
            }
            // MCP initialization also succeeds for a blocked channel. Only the
            // local vendor's channel registration diagnostic enables delivery.
            if let Some((_, status)) = line.split_once(&prefix) {
                if matches!(
                    status,
                    "Channel notifications registered"
                        | "Channel notifications re-registered after reconnect"
                ) {
                    self.registered = true;
                } else if status.starts_with("Channel notifications skipped:") {
                    self.registered = false;
                }
            }
        }
    }
}

pub(super) fn safe_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| unavailable())?;
    let info = file.metadata().map_err(|_| unavailable())?;
    if !info.is_file() || info.uid() != owner_uid() {
        return Err(unavailable());
    }
    Ok(file)
}

fn tool(name: &str, description: &str, reply: bool) -> Value {
    let mut schema = json!({
        "type":"object", "properties":{"reply_id":{"type":"string"}},
        "required":["reply_id"], "additionalProperties":false,
    });
    if reply {
        schema["properties"]["text"] = json!({"type":"string"});
        schema["required"] = json!(["reply_id", "text"]);
    }
    json!({"name":name, "description":description, "inputSchema":schema})
}

fn tool_result(text: &str, error: bool) -> Value {
    json!({"content":[{"type":"text","text":text}],"isError":error})
}

fn configure(stream: &UnixStream) -> Result<()> {
    stream.set_nonblocking(false).map_err(|_| unavailable())?;
    stream
        .set_read_timeout(Some(RPC_TIMEOUT))
        .map_err(|_| unavailable())?;
    stream
        .set_write_timeout(Some(RPC_TIMEOUT))
        .map_err(|_| unavailable())
}

fn read_frame<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<Option<T>> {
    let mut bytes = Vec::new();
    input
        .take(FRAME + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| unavailable())?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() as u64 > FRAME || bytes.last() != Some(&b'\n') {
        return Err(unavailable());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| unavailable())
}

fn write_frame(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    let bytes = encode_frame(value)?.ok_or_else(unavailable)?;
    write_encoded(output, &bytes)
}

fn encode_frame(value: &impl Serialize) -> Result<Option<Vec<u8>>> {
    let bytes = serde_json::to_vec(value).map_err(|_| unavailable())?;
    Ok(((bytes.len() as u64) < FRAME).then_some(bytes))
}

fn write_encoded(output: &mut impl Write, bytes: &[u8]) -> Result<()> {
    output
        .write_all(bytes)
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|_| unavailable())
}

pub fn unavailable() -> Error {
    Error::new(
        6,
        "channel_unavailable",
        "Claude Code did not verify the selected interactive channel.",
    )
}
