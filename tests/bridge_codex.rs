#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::Value;
use std::{path::Path, process::Command};

fn bridge(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_irich"));
    command
        .env("IRICH_CONFIG_DIR", config)
        .args(["--json", "bridge"]);
    command
}

#[test]
fn agent_alias_survives_config_updates_and_origins_do_not_share_settings() {
    let config = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let executable = env!("CARGO_BIN_EXE_irich");
    let created = bridge(config.path())
        .args([
            "agent",
            "add",
            "research",
            "--harness",
            "codex",
            "--workspace",
        ])
        .arg(workspace.path())
        .args(["--binary", executable, "--profile-mode", "custom"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let created: Value = serde_json::from_slice(&created.stdout).unwrap();

    let updated = bridge(config.path())
        .args(["agent", "update", "research", "--name", "Research Lab"])
        .output()
        .unwrap();
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let updated: Value = serde_json::from_slice(&updated.stdout).unwrap();
    assert_eq!(created["id"], updated["id"]);
    assert_eq!(created["profile_revision"], updated["profile_revision"]);
    assert_eq!(updated["name"], "Research Lab");

    let other = bridge(config.path())
        .args(["--origin", "https://example.com", "agent", "list"])
        .output()
        .unwrap();
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&other.stdout).unwrap()["items"],
        serde_json::json!([])
    );
}

#[test]
fn opaque_bridge_ids_can_start_with_a_hyphen() {
    let config = tempfile::tempdir().unwrap();
    let id = "-AAAAAAAAAAAAAAAAAAAAA";
    for (action, code) in [
        ("connect", "offer_unavailable"),
        ("attach", "session_not_found"),
        ("stop", "session_not_found"),
        ("disconnect", "session_not_found"),
        ("session-worker", "session_not_found"),
    ] {
        let output = bridge(config.path()).args([action, id]).output().unwrap();
        assert!(!output.status.success(), "{action} accepted a missing ID");
        let error = serde_json::from_slice::<Value>(&output.stderr)
            .unwrap_or_else(|_| panic!("{action}: {}", String::from_utf8_lossy(&output.stderr)));
        assert_eq!(error["code"], code, "{action}");
    }
}

mod codex {
    use super::{Value, bridge};
    use serde_json::json;
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    use tungstenite::Message;

    const REQUESTED: &str = "requested-thread";
    const SIBLING: &str = "sibling-thread";
    const LOCAL: &str = "foreign-turn";
    const REMOTE: &str = "verified-remote-turn";
    const COMMAND: &str = "AAAAAAAAAAAAAAAAAAAAAQ";
    const TURN: &str = "AAAAAAAAAAAAAAAAAAAAAg";
    const DECISION: &str = "AAAAAAAAAAAAAAAAAAAAAw";
    const NATIVE_APPROVAL: u64 = 808;
    const QUEUED_TOOL: u64 = 810;
    const DIRECT_TOOL: u64 = 811;
    const IDLE_TOOL: u64 = 812;

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ReplyMode {
        Normal,
        McpPresent,
        McpUnknown,
        LostStart,
        AutoStart,
        ReceiptLimit,
        Streaming,
        Approval,
        Contaminated,
        OverriddenPolicy,
    }

    fn limited_reply() -> String {
        // NUL takes six bytes in a JSON string. The final two bytes are one UTF-8 scalar.
        "\0".repeat(256 * 1024 - 2) + "é"
    }

    struct App {
        root: tempfile::TempDir,
        socket: PathBuf,
        home: PathBuf,
        _isolated_home: Option<tempfile::TempDir>,
        stop: Arc<AtomicBool>,
        calls: Arc<Mutex<Vec<Value>>>,
        local_deny: Arc<AtomicBool>,
        recovery_gate: Arc<RecoveryGate>,
        accept: Option<thread::JoinHandle<()>>,
    }

    #[derive(Default)]
    struct RecoveryGate {
        hold: AtomicBool,
        waiting: AtomicBool,
    }

    impl App {
        fn spawn(mode: ReplyMode) -> Self {
            let root = tempfile::Builder::new()
                .prefix("ic-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .unwrap();
            let root_path = root.path().canonicalize().unwrap();
            let isolated = (mode == ReplyMode::OverriddenPolicy).then(|| {
                tempfile::Builder::new()
                    .prefix("ic-policy-")
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir_in("/tmp")
                    .unwrap()
            });
            let home = if let Some(isolated) = &isolated {
                isolated.path().canonicalize().unwrap()
            } else {
                let path = root_path.join("codex");
                fs::create_dir(&path).unwrap();
                path
            };
            let socket = root_path.join("app.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let local_deny = Arc::new(AtomicBool::new(false));
            let recovery_gate = Arc::new(RecoveryGate::default());
            let accept = {
                let (stop, calls, home, local_deny, recovery_gate) = (
                    stop.clone(),
                    calls.clone(),
                    home.clone(),
                    local_deny.clone(),
                    recovery_gate.clone(),
                );
                thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if let Ok((stream, _)) = listener.accept() {
                            let (calls, home, stop, local_deny, recovery_gate) = (
                                calls.clone(),
                                home.clone(),
                                stop.clone(),
                                local_deny.clone(),
                                recovery_gate.clone(),
                            );
                            thread::spawn(move || {
                                serve(
                                    stream,
                                    &home,
                                    &calls,
                                    &stop,
                                    &local_deny,
                                    &recovery_gate,
                                    mode,
                                )
                            });
                        } else {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                })
            };
            Self {
                root,
                socket,
                home,
                _isolated_home: isolated,
                stop,
                calls,
                local_deny,
                recovery_gate,
                accept: Some(accept),
            }
        }

        fn killed(&self) -> bool {
            // A new connection must still reach the original listener after bridge disconnect.
            UnixStream::connect(&self.socket).is_err()
        }
    }

    impl Drop for App {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.accept.take().unwrap().join().unwrap();
        }
    }

    fn serve(
        stream: UnixStream,
        home: &Path,
        calls: &Mutex<Vec<Value>>,
        stop: &AtomicBool,
        local_deny: &AtomicBool,
        recovery_gate: &RecoveryGate,
        mode: ReplyMode,
    ) {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let Ok(mut ws) = tungstenite::accept(stream) else {
            return;
        };
        ws.get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut awaiting_approval = false;
        let mut ready_to_emit_idle_tool = false;
        let mut waiting_to_finish = false;
        while !stop.load(Ordering::Relaxed) {
            if awaiting_approval && local_deny.load(Ordering::Acquire) {
                resolve_approval(&mut ws, false);
                awaiting_approval = false;
            }
            if waiting_to_finish && local_deny.load(Ordering::Acquire) {
                waiting_to_finish = false;
                for (method, params) in [
                    (
                        "item/completed",
                        json!({"threadId":REQUESTED,"turnId":REMOTE,"item":{
                            "id":"shell-stream","type":"commandExecution","status":"completed","command":"hidden local command","aggregatedOutput":"hidden local output"
                        }}),
                    ),
                    (
                        "turn/completed",
                        json!({"threadId":REQUESTED,"turn":{"id":REMOTE,"status":"completed"}}),
                    ),
                ] {
                    ws.send(Message::text(event(method, params).to_string()))
                        .unwrap();
                }
            }
            if ready_to_emit_idle_tool && local_deny.swap(false, Ordering::AcqRel) {
                ws.send(Message::text(
                    native_tool(IDLE_TOOL, LOCAL, "irich_list", json!({})).to_string(),
                ))
                .unwrap();
            }
            let request: Value = match ws.read() {
                Ok(Message::Text(text)) => serde_json::from_str(&text).unwrap(),
                Err(tungstenite::Error::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                _ => return,
            };
            calls.lock().unwrap().push(request.clone());
            if request["id"] == NATIVE_APPROVAL && request.get("method").is_none() {
                if awaiting_approval {
                    let approved = request["result"]["decision"] == "accept"
                        && !local_deny.load(Ordering::Acquire);
                    resolve_approval(&mut ws, approved);
                    awaiting_approval = false;
                }
                continue;
            }
            if matches!(
                request["id"].as_u64(),
                Some(QUEUED_TOOL | DIRECT_TOOL | IDLE_TOOL)
            ) && request.get("method").is_none()
            {
                continue;
            }
            let method = request["method"].as_str().unwrap();
            let to_send = match method {
                "initialize" => {
                    if recovery_gate.hold.load(Ordering::Acquire) {
                        recovery_gate.waiting.store(true, Ordering::Release);
                        let deadline = Instant::now() + Duration::from_secs(4);
                        while recovery_gate.hold.load(Ordering::Acquire)
                            && !stop.load(Ordering::Relaxed)
                            && Instant::now() < deadline
                        {
                            thread::sleep(Duration::from_millis(10));
                        }
                        recovery_gate.waiting.store(false, Ordering::Release);
                    }
                    json!({"userAgent":"codex_cli_rs/0.177.4 (Test)","codexHome":home})
                }
                "initialized" => continue,
                "account/read" => json!({"requiresOpenaiAuth":true,"account":{"type":"apiKey"}}),
                "thread/loaded/list" => {
                    json!({"data":["discard",REQUESTED,SIBLING],"nextCursor":null})
                }
                "thread/read" => {
                    assert_eq!(request["params"]["includeTurns"], false);
                    json!({"thread":{"id":request["params"]["threadId"],"ephemeral":false,"status":{"type":"idle"}}})
                }
                "config/read" if mode == ReplyMode::OverriddenPolicy => {
                    let features = [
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
                    let mut disabled = features
                        .into_iter()
                        .map(|name| (name.to_owned(), json!(false)))
                        .collect::<serde_json::Map<String, Value>>();
                    disabled.insert("default_mode_request_user_input".to_owned(), json!(true));
                    json!({"config":{"approval_policy":"never","sandbox_mode":"read-only",
                        "web_search":"disabled","agents":{"enabled":false},"features":disabled}})
                }
                "mcpServerStatus/list" => {
                    let target = &request["params"]["threadId"];
                    assert!(
                        target == REQUESTED || (mode == ReplyMode::LostStart && target == SIBLING)
                    );
                    match mode {
                        ReplyMode::McpPresent => json!({"data":[{"name":"private-server-sentinel",
                            "tools":{"private-tool-sentinel":{"description":"sensitive fixture text"}}}],"nextCursor":null}),
                        ReplyMode::McpUnknown => {
                            json!({"data":[{"name":"private-server-sentinel"}],"nextCursor":null})
                        }
                        _ => json!({"data":[],"nextCursor":null}),
                    }
                }
                "thread/resume" => {
                    assert_eq!(request["params"]["excludeTurns"], true);
                    if mode == ReplyMode::OverriddenPolicy {
                        ws.send(Message::text(json!({"id":request["id"],"result":{
                            "thread":{"id":request["params"]["threadId"],"turns":[]},
                            "model":"gpt-5.4","modelProvider":"openai","approvalPolicy":"on-request",
                            "sandbox":{"type":"dangerFullAccess"},"activePermissionProfile":null,
                        }}).to_string())).unwrap();
                        continue;
                    }
                    json!({
                        "thread":{"id":request["params"]["threadId"]},"model":if mode == ReplyMode::McpPresent {"fixture/provider-model"} else {"fixture-model"},
                        "sandbox":{"type":"readOnly"},"approvalPolicy":"on-request",
                    })
                }
                "thread/queue/list" => json!({"data":[],"nextCursor":null}),
                "thread/queue/delete" => json!({"deleted":false}),
                "thread/queue/add" => {
                    json!({"queuedSubmission":{"id":"queued","clientUserMessageId":request["params"]["clientUserMessageId"]}})
                }
                "thread/queue/start" => {
                    assert_eq!(request["params"]["queuedSubmissionId"], "queued");
                    if mode == ReplyMode::LostStart {
                        return;
                    }
                    let notifications = [
                        event(
                            "turn/started",
                            json!({"threadId":REQUESTED,"turn":{"id":REMOTE,"status":"inProgress"}}),
                        ),
                        event(
                            "item/agentMessage/delta",
                            json!({"threadId":REQUESTED,"turnId":LOCAL,"itemId":"bad","delta":"foreign"}),
                        ),
                        event(
                            "item/agentMessage/delta",
                            json!({"threadId":"discard","turnId":REMOTE,"itemId":"bad","delta":"other thread"}),
                        ),
                        event(
                            "item/completed",
                            json!({"threadId":REQUESTED,"turnId":REMOTE,"item":{"id":"input","type":"userMessage","clientId":COMMAND,"content":[{"type":"text","text":"private input"}]}}),
                        ),
                    ];
                    for notification in notifications {
                        ws.send(Message::text(notification.to_string())).unwrap();
                    }
                    if mode == ReplyMode::Contaminated {
                        ws.send(Message::text(
                            event(
                                "item/completed",
                                json!({
                                    "threadId":REQUESTED,"turnId":REMOTE,
                                    "item":{"id":"terminal-input","type":"userMessage"}
                                }),
                            )
                            .to_string(),
                        ))
                        .unwrap();
                    }
                    if mode == ReplyMode::Contaminated {
                        ws.send(Message::text(
                            native_tool(
                                QUEUED_TOOL,
                                REMOTE,
                                "irich_file",
                                json!({"type":"upload"}),
                            )
                            .to_string(),
                        ))
                        .unwrap();
                    }
                    if mode != ReplyMode::ReceiptLimit {
                        let chunk = event(
                            "item/agentMessage/delta",
                            json!({
                                "threadId":REQUESTED,"turnId":REMOTE,"itemId":"answer","delta":"early "
                            }),
                        );
                        ws.send(Message::text(chunk.to_string())).unwrap();
                    } else {
                        let reply = limited_reply();
                        for delta in [&reply[..128 * 1024], &reply[128 * 1024..]] {
                            let chunk = event(
                                "item/agentMessage/delta",
                                json!({
                                    "threadId":REQUESTED,"turnId":REMOTE,"itemId":"large","delta":delta
                                }),
                            );
                            ws.send(Message::text(chunk.to_string())).unwrap();
                        }
                        let completed = event(
                            "item/completed",
                            json!({
                                "threadId":REQUESTED,"turnId":REMOTE,
                                "item":{"id":"large","type":"agentMessage","text":reply}
                            }),
                        );
                        ws.send(Message::text(completed.to_string())).unwrap();
                    }
                    json!({"turn":{"id":REMOTE,"status":"inProgress"}})
                }
                "turn/interrupt" => json!({}),
                _ => panic!("Unexpected RPC {method}"),
            };
            let reply = if mode == ReplyMode::AutoStart && method == "thread/queue/start" {
                json!({"id":request["id"],"error":{"code":-32600,"message":"fixture TUI already began queued message"}})
            } else {
                json!({"id":request["id"],"result":to_send})
            };
            ws.send(Message::text(reply.to_string())).unwrap();
            if mode == ReplyMode::Contaminated && method == "thread/queue/list" {
                ready_to_emit_idle_tool = true;
            }
            if method == "thread/queue/start" {
                if mode == ReplyMode::Contaminated {
                    ws.send(Message::text(
                        native_tool(DIRECT_TOOL, REMOTE, "irich_tab", json!({"type":"snapshot"}))
                            .to_string(),
                    ))
                    .unwrap();
                    continue;
                }
                if mode != ReplyMode::ReceiptLimit {
                    let chunk = event(
                        "item/agentMessage/delta",
                        json!({
                            "threadId":REQUESTED,"turnId":REMOTE,"itemId":"answer","delta":"reply"
                        }),
                    );
                    ws.send(Message::text(chunk.to_string())).unwrap();
                }
                if mode == ReplyMode::Streaming {
                    let command = event(
                        "item/started",
                        json!({"threadId":REQUESTED,"turnId":REMOTE,"item":{
                            "id":"shell-stream","type":"commandExecution","status":"inProgress","command":"hidden local command"
                        }}),
                    );
                    ws.send(Message::text(command.to_string())).unwrap();
                    waiting_to_finish = true;
                    continue;
                }
                if mode == ReplyMode::Approval {
                    for (id, turn) in [(NATIVE_APPROVAL + 1, LOCAL), (NATIVE_APPROVAL, REMOTE)] {
                        ws.send(Message::text(json!({
                            "id":id, "method":"item/commandExecution/requestApproval", "params":{
                                "threadId":REQUESTED,"turnId":turn,"itemId":"shell-1",
                                "command":"pwd","availableDecisions":["accept","decline"],
                            }
                        }).to_string())).unwrap();
                    }
                    awaiting_approval = true;
                    continue;
                }
                for notification in [
                    event(
                        "item/reasoning/textDelta",
                        json!({"threadId":REQUESTED,"turnId":REMOTE,"delta":"private chain"}),
                    ),
                    event(
                        "turn/completed",
                        json!({"threadId":REQUESTED,"turn":{"id":LOCAL,"status":"completed"}}),
                    ),
                    event(
                        "turn/completed",
                        json!({"threadId":REQUESTED,"turn":{"id":REMOTE,"status":"completed"}}),
                    ),
                ] {
                    ws.send(Message::text(notification.to_string())).unwrap();
                }
            }
        }
    }

    fn resolve_approval(ws: &mut tungstenite::WebSocket<UnixStream>, allowed: bool) {
        for message in [
            event(
                "serverRequest/resolved",
                json!({"threadId":REQUESTED,"requestId":NATIVE_APPROVAL}),
            ),
            event(
                "item/completed",
                json!({
                    "threadId":REQUESTED,"turnId":REMOTE,
                    "item":{"id":"shell-1","type":"commandExecution","status":if allowed {"completed"} else {"declined"}},
                }),
            ),
            event(
                "turn/completed",
                json!({"threadId":REQUESTED,"turn":{"id":REMOTE,"status":"completed"}}),
            ),
        ] {
            ws.send(Message::text(message.to_string())).unwrap();
        }
    }

    fn native_tool(id: u64, turn: &str, name: &str, arguments: Value) -> Value {
        json!({"id":id,"method":"item/tool/call","params":{
            "threadId":REQUESTED,"turnId":turn,"tool":name,"arguments":arguments
        }})
    }

    fn event(method: &str, params: Value) -> Value {
        json!({ "method":method,"params":params })
    }

    #[track_caller]
    fn success(output: Output) -> Value {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    #[track_caller]
    fn error(output: Output) -> Value {
        assert!(
            !output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice(&output.stderr).unwrap()
    }

    fn add(config: &Path, workspace: &Path, home: &Path) {
        success(
            bridge(config)
                .args([
                    "agent",
                    "add",
                    "research",
                    "--harness",
                    "codex",
                    "--workspace",
                ])
                .arg(workspace)
                .args([
                    "--binary",
                    env!("CARGO_BIN_EXE_irich"),
                    "--profile-mode",
                    "custom",
                    "--codex-home",
                ])
                .arg(home)
                .output()
                .unwrap(),
        );
    }

    fn share(config: &Path, path: &Path, thread: &str) -> Output {
        bridge(config)
            .args([
                "share", "--agent", "research", "--thread", thread, "--socket",
            ])
            .arg(path)
            .output()
            .unwrap()
    }

    #[test]
    fn codex_offers_report_only_verified_mcp_scope_and_safe_model_labels() {
        for (mode, expected) in [
            (
                ReplyMode::McpPresent,
                json!({"scope":"conversation","tools_available":true}),
            ),
            (
                ReplyMode::Normal,
                json!({"scope":"conversation","tools_available":false}),
            ),
            (ReplyMode::McpUnknown, json!({"scope":"unknown"})),
        ] {
            let config = tempfile::tempdir().unwrap();
            let workspace = tempfile::tempdir().unwrap();
            let app = App::spawn(mode);
            add(config.path(), workspace.path(), &app.home);
            let offer = success(share(config.path(), &app.socket, REQUESTED));
            assert_eq!(offer["mcp"], expected);
            assert_eq!(
                offer["access"]["model"],
                if mode == ReplyMode::McpPresent {
                    "fixture/provider-model"
                } else {
                    "fixture-model"
                }
            );
            assert!(!offer.to_string().contains("sentinel"));
            assert!(!offer.to_string().contains("sensitive fixture text"));
        }
    }

    #[test]
    fn shares_remember_the_device_that_was_paired_when_verified() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let app = App::spawn(ReplyMode::Normal);
        add(config.path(), workspace.path(), &app.home);
        let root = fs::read_dir(config.path().join("bridge"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let share_record = || {
            let offer = success(share(config.path(), &app.socket, REQUESTED));
            assert_eq!(offer["code"], &offer["id"].as_str().unwrap()[..8]);
            assert_eq!(offer["access"]["sandbox"], "read_only");
            assert_eq!(offer["access"]["model"], "fixture-model");
            record(
                &root
                    .join("offers")
                    .join(format!("{}.json", offer["id"].as_str().unwrap())),
            )
        };
        let local = share_record();
        assert!(local["device_id"].is_null());
        for device in [COMMAND, TURN] {
            let metadata = root.join("device.json");
            fs::write(
                &metadata,
                json!({"id": device, "account":"fixture", "storage":"keyring"}).to_string(),
            )
            .unwrap();
            fs::set_permissions(&metadata, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(share_record()["device_id"], device);
        }
    }

    struct ExternalConnection<'a> {
        config: &'a Path,
        id: &'a str,
    }

    impl Drop for ExternalConnection<'_> {
        fn drop(&mut self) {
            let _ = bridge(self.config).args(["disconnect", self.id]).output();
        }
    }

    fn record_path(config: &Path, session: &str) -> PathBuf {
        let profile = fs::read_dir(config.join("bridge"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        profile.join("sessions").join(session).join("record.json")
    }

    fn record(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn request(record: &Value, mut payload: Value) -> Value {
        payload["version"] = record["version"].clone();
        payload["context"] = record["context"].clone();
        payload["binding"] = record["binding"].clone();
        payload["instance"] = record["control"]["instance"].clone();
        payload["authorization"] = record["authorization"].clone();
        let socket = record["control"]["socket"]["path"].as_str().unwrap();
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        writeln!(stream, "{payload}").unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    fn poll_until(record: &Value, expected: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let events = request(record, json!({"type":"poll","ack":0}));
            assert_eq!(events["type"], "events");
            if events["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["event"]["type"] == expected)
            {
                return events;
            }
            assert!(Instant::now() < deadline, "Missing {expected} in {events}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn exclusive_recovery_refuses_live_native_policy_overrides() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let runtime = tempfile::Builder::new()
            .prefix("irich-")
            .tempdir_in("/tmp")
            .unwrap();
        let app = App::spawn(ReplyMode::OverriddenPolicy);
        let locator = runtime.path().join("codex.sock");
        std::os::unix::fs::symlink(&app.socket, &locator).unwrap();
        add(config.path(), workspace.path(), &app.home);
        let offer = success(share(config.path(), &locator, REQUESTED));
        let attached = success(
            bridge(config.path())
                .args(["connect", offer["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let id = attached["session_id"].as_str().unwrap();
        let path = record_path(config.path(), id);
        let mut old = record(&path);
        let pid = old["control"]["process"]["pid"]
            .as_u64()
            .unwrap()
            .to_string();
        assert!(
            Command::new("/bin/kill")
                .args(["-KILL", &pid])
                .status()
                .unwrap()
                .success()
        );
        let root = path.parent().unwrap().parent().unwrap().parent().unwrap();
        let bin = workspace.path().join("codex-fixture");
        fs::write(&bin, "#!/bin/sh\nprintf 'codex-cli 0.177.4\\n'\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        old["agent"]["mode"] = json!("irich_only");
        old["agent"]["model"] = json!("gpt-5.4");
        old["agent"]["binary"] = json!(bin);
        old["owner"] = json!("managed");
        old["control"] = Value::Null;
        old["source"]["profile"] = json!({
            "mode":"irich_only","inherited":false,"sandbox":"readOnly","approval_policy":"never","model":"gpt-5.4"
        });
        old["source"]["tools"] = json!({"root":root,"session":id});
        fs::write(root.join("agents.json"), json!([old["agent"]]).to_string()).unwrap();
        fs::write(&path, old.to_string()).unwrap();
        let baseline = app.calls.lock().unwrap().len();

        let rejected = error(
            bridge(config.path())
                .args(["recover", id])
                .output()
                .unwrap(),
        );
        assert_eq!(rejected["code"], "reconnect_required");
        assert!(
            rejected["message"]
                .as_str()
                .unwrap()
                .contains("sandbox and approval policy"),
            "{rejected}"
        );
        assert_eq!(record(&path)["stage"], "reconnect_required");
        let calls = app.calls.lock().unwrap();
        let config_read = calls[baseline..]
            .iter()
            .find(|request| request["method"] == "config/read")
            .unwrap();
        assert_eq!(
            config_read["params"]["cwd"],
            json!(runtime.path().canonicalize().unwrap())
        );
        let reads: Vec<_> = calls[baseline..]
            .iter()
            .filter(|request| request["method"] == "thread/resume")
            .collect();
        assert_eq!(reads.len(), 1);
        assert_eq!(
            reads[0]["params"],
            json!({"threadId":REQUESTED,"excludeTurns":true})
        );
        assert!(
            calls[baseline..]
                .iter()
                .all(|request| request["method"] != "thread/settings/update")
        );
    }

    #[test]
    fn exact_attachment_filters_early_events_and_leaves_external_server_alive() {
        assert_exact_attachment(ReplyMode::Normal);
    }

    #[test]
    fn tui_can_win_start_without_duplicating_the_remote_turn() {
        assert_exact_attachment(ReplyMode::AutoStart);
    }

    #[test]
    fn delivers_the_exact_receipt_limit_with_early_deltas_and_final_text() {
        assert_exact_attachment(ReplyMode::ReceiptLimit);
    }

    #[test]
    fn first_native_approval_wins_and_only_attributed_requests_are_forwarded() {
        for local_wins in [true, false] {
            let config = tempfile::tempdir().unwrap();
            let workspace = tempfile::tempdir().unwrap();
            let app = App::spawn(ReplyMode::Approval);
            add(config.path(), workspace.path(), &app.home);
            let offer = success(share(config.path(), &app.socket, REQUESTED));
            let attached = success(
                bridge(config.path())
                    .args(["connect", offer["id"].as_str().unwrap()])
                    .output()
                    .unwrap(),
            );
            let id = attached["session_id"].as_str().unwrap();
            let _cleanup = ExternalConnection {
                config: config.path(),
                id,
            };
            let path = record_path(config.path(), id);
            let attached = record(&path);
            let submission = request(
                &attached,
                json!({"type":"dispatch","command":{
                    "type":"send","id":COMMAND,"turn_id":TURN,"text":"Confirm a workspace operation"
                }}),
            );
            assert_eq!(submission["event"]["type"], "accepted");
            let prompts = poll_until(&attached, "approval_requested");
            let approvals: Vec<_> = prompts["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["event"]["type"] == "approval_requested")
                .collect();
            assert_eq!(approvals.len(), 1);
            let prompt = &approvals[0]["event"];
            let decide = json!({"type":"dispatch","command":{
                "type":"approval_decision","id":DECISION,"turn_id":TURN,
                "request_id":prompt["request_id"],"request_fingerprint":prompt["request_fingerprint"],
                "decision":"allow_once"
            }});
            if local_wins {
                app.local_deny.store(true, Ordering::Release);
            }
            let submitted = request(&attached, decide.clone());
            if !local_wins {
                assert_eq!(submitted["event"]["type"], "accepted");
            }
            let events = poll_until(&attached, "approval_resolved");
            let resolved = events["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["event"]["type"] == "approval_resolved")
                .unwrap();
            assert_eq!(
                resolved["event"]["status"],
                if local_wins { "denied" } else { "allowed" }
            );
            if local_wins {
                let _ = request(&attached, decide);
            } else {
                let pid = attached["control"]["process"]["pid"].as_u64().unwrap();
                assert!(
                    Command::new("/bin/kill")
                        .args(["-KILL", &pid.to_string()])
                        .status()
                        .unwrap()
                        .success()
                );
                success(
                    bridge(config.path())
                        .args(["recover", id])
                        .output()
                        .unwrap(),
                );
                let recovered = record(&path);
                let events = poll_until(&recovered, "approval_resolved");
                let spooled = events["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|entry| entry["event"]["type"] == "approval_resolved")
                    .unwrap();
                assert_eq!(spooled, resolved);
                let replay = request(&recovered, decide.clone());
                assert_eq!(replay["event"], resolved["event"]);
                let ack = request(
                    &recovered,
                    json!({"type":"poll","ack":resolved["position"]}),
                );
                assert_eq!(ack["type"], "events");
                assert_eq!(request(&recovered, decide)["event"], resolved["event"]);
            }
            let calls = app.calls.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .filter(|call| call["id"] == NATIVE_APPROVAL)
                    .count()
                    <= 1
            );
            assert!(!calls.iter().any(|call| call["id"] == NATIVE_APPROVAL + 1));
        }
    }

    #[test]
    fn rejects_website_tools_and_interrupt_after_local_input_in_a_managed_session() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let app = App::spawn(ReplyMode::Contaminated);
        add(config.path(), workspace.path(), &app.home);
        let offer = success(share(config.path(), &app.socket, REQUESTED));
        let attached = success(
            bridge(config.path())
                .args(["connect", offer["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let session = attached["session_id"].as_str().unwrap();
        let _cleanup = ExternalConnection {
            config: config.path(),
            id: session,
        };
        let path = record_path(config.path(), session);
        let mut attached = record(&path);
        let old_worker = attached["control"]["process"]["pid"]
            .as_u64()
            .unwrap()
            .to_string();
        assert!(
            Command::new("/bin/kill")
                .args(["-KILL", &old_worker])
                .status()
                .unwrap()
                .success()
        );

        // Reattach the managed worker to a fixture App Server and live terminal endpoint.
        let root = path.parent().unwrap().parent().unwrap().parent().unwrap();
        let runtime = tempfile::Builder::new()
            .prefix("ic-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let socket_dir = runtime.path().canonicalize().unwrap();
        let process = attached["source"]["process"].clone();
        let terminal_path =
            socket_dir.join(format!("{}.fixture", process["pid"].as_u64().unwrap()));
        let _terminal = UnixListener::bind(&terminal_path).unwrap();
        let terminal = fs::symlink_metadata(&terminal_path).unwrap();
        attached["terminal"] = json!({"binary":"/usr/bin/false", "socket_dir":socket_dir,"name":"fixture",
            "process":process,"device":terminal.dev(),"inode":terminal.ino()});
        attached["owner"] = json!("managed");
        attached["source"]["profile"]["inherited"] = json!(false);
        attached["source"]["tools"] = json!({"root":root,"session":session});
        fs::write(&path, attached.to_string()).unwrap();
        let tools_path = socket_dir.join("tools");
        let tools = UnixListener::bind(&tools_path).unwrap();
        tools.set_nonblocking(true).unwrap();
        let socket = fs::symlink_metadata(&tools_path).unwrap();
        let manifest_path = root.join("tools.json");
        fs::write(
            &manifest_path,
            json!({"process":process,"socket":{
                "locator":tools_path,"path":tools_path,"device":socket.dev(),"inode":socket.ino()
            }})
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        success(
            bridge(config.path())
                .args(["recover", session])
                .output()
                .unwrap(),
        );
        let attached = record(&path);

        app.local_deny.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok((mut stream, _)) = tools.accept() {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = String::new();
                BufReader::new(&stream).read_line(&mut input).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&input).unwrap()["name"],
                    "irich_list"
                );
                writeln!(stream, "{{\"items\":[]}}").unwrap();
                break;
            }
            assert!(
                Instant::now() < deadline,
                "The idle local tool was discarded"
            );
            thread::sleep(Duration::from_millis(20));
        }
        request(
            &attached,
            json!({"type":"dispatch","command":{
                "type":"send","id":COMMAND,"turn_id":TURN,"text":"attributed prompt"
            }}),
        );
        poll_until(&attached, "started");
        assert_eq!(
            request(
                &attached,
                json!({"type":"dispatch","command":{
                    "type":"interrupt","id":DECISION,"turn_id":TURN
                }})
            )["event"]["type"],
            "accepted"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                tools.accept().is_err(),
                "A tool was dispatched after the turn lost attribution"
            );
            let calls = app.calls.lock().unwrap();
            assert!(!calls.iter().any(|call| call["method"] == "turn/interrupt"));
            if [QUEUED_TOOL, DIRECT_TOOL].into_iter().all(|id| {
                calls
                    .iter()
                    .any(|call| call["id"] == id && call["result"]["success"] == false)
            }) {
                assert!(
                    calls
                        .iter()
                        .any(|call| call["id"] == IDLE_TOOL && call["result"]["success"] == true)
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Codex did not receive tool refusals"
            );
            drop(calls);
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_exact_attachment(mode: ReplyMode) {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let external = App::spawn(mode);
        add(config.path(), workspace.path(), &external.home);
        let offer = success(share(config.path(), &external.socket, REQUESTED));
        assert!(offer.get("thread_id").is_none() && offer.get("socket").is_none());
        let offer_id = offer["id"].as_str().unwrap();
        let attached = success(
            bridge(config.path())
                .args(["connect", offer_id])
                .output()
                .unwrap(),
        );
        let session_id = attached["session_id"].as_str().unwrap();
        let _cleanup = ExternalConnection {
            config: config.path(),
            id: session_id,
        };
        let path = record_path(config.path(), session_id);
        let attached = record(&path);
        assert_eq!(attached["source"]["thread_id"], REQUESTED);
        assert_eq!(attached["source"]["profile"]["inherited"], true);
        assert_eq!(
            error(
                bridge(config.path())
                    .args(["connect", offer_id])
                    .output()
                    .unwrap()
            )["code"],
            "offer_unavailable"
        );
        let second = success(share(config.path(), &external.socket, REQUESTED));
        assert_eq!(
            error(
                bridge(config.path())
                    .args(["connect", second["id"].as_str().unwrap()])
                    .output()
                    .unwrap()
            )["code"],
            "reconnect_required"
        );
        assert_eq!(
            error(
                bridge(config.path())
                    .args(["stop", session_id])
                    .output()
                    .unwrap()
            )["code"],
            "local_command_rejected"
        );

        let mut wrong_profile = attached.clone();
        wrong_profile["context"]["profile"] = "other".into();
        assert_eq!(
            request(&wrong_profile, json!({"type":"inspect"}))["type"],
            "denied"
        );
        let submitted = request(
            &attached,
            json!({
                "type":"dispatch","command":{"type":"send","id":COMMAND,"turn_id":TURN,"text":"private question"}
            }),
        );
        assert_eq!(submitted["event"]["type"], "accepted");
        let first = poll_until(&attached, "completed");
        let second = poll_until(&attached, "completed");
        assert_eq!(first, second);
        let replay = || {
            request(
                &attached,
                json!({"type":"dispatch","command":{"type":"send","id":COMMAND,"turn_id":TURN,"text":"private question"}}),
            )
        };
        assert_eq!(replay()["event"]["type"], "completed");
        let events = first["events"].as_array().unwrap();
        let forwarded_turns: Vec<_> = events
            .iter()
            .filter(|event| event["event"]["type"] == "completed")
            .map(|event| event["event"]["harness_turn_id"].as_str().unwrap())
            .collect();
        assert_eq!(forwarded_turns, [REMOTE]);
        let text = events.last().unwrap()["event"]["text"].as_str().unwrap();
        if mode == ReplyMode::ReceiptLimit {
            assert_eq!(text.len(), 256 * 1024);
            assert!(text == limited_reply());
        } else {
            assert_eq!(text, "early reply");
        }
        assert_eq!(
            request(
                &attached,
                json!({"type":"poll","ack":events.last().unwrap()["position"]})
            )["events"],
            json!([])
        );
        assert_eq!(replay()["event"]["type"], "completed_receipt");
        assert!(
            !fs::read_to_string(&path)
                .unwrap()
                .contains("private question")
        );
        assert!(!fs::read_to_string(&path).unwrap().contains("early reply"));
        success(
            bridge(config.path())
                .args(["agent", "remove", "research"])
                .output()
                .unwrap(),
        );
        assert_eq!(
            request(&attached, json!({"type":"poll","ack":0}))["type"],
            "denied"
        );
        let stopped = success(
            bridge(config.path())
                .args(["disconnect", session_id])
                .output()
                .unwrap(),
        );
        assert_eq!(stopped["state"], "disconnected");
        assert!(!external.killed());
        let calls = external.calls.lock().unwrap();
        let reads: Vec<_> = calls
            .iter()
            .filter(|call| call["method"] == "thread/resume")
            .collect();
        assert_eq!(
            reads.len(),
            3,
            "two offered profiles are verified and one is connected"
        );
        assert!(
            reads
                .iter()
                .all(|call| call["params"] == json!({"threadId":REQUESTED,"excludeTurns":true}))
        );
    }

    #[test]
    fn codex_streams_an_attributed_preview_and_persists_safe_progress() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let app = App::spawn(ReplyMode::Streaming);
        add(config.path(), workspace.path(), &app.home);
        let offer = success(share(config.path(), &app.socket, REQUESTED));
        let attached = success(
            bridge(config.path())
                .args(["connect", offer["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let session = attached["session_id"].as_str().unwrap();
        let _cleanup = ExternalConnection {
            config: config.path(),
            id: session,
        };
        let path = record_path(config.path(), session);
        let attached = record(&path);
        request(
            &attached,
            json!({"type":"dispatch","command":{
                "type":"send","id":COMMAND,"turn_id":TURN,"text":"website prompt"
            }}),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let snapshot = record(&path);
            let preview = &snapshot["preview"];
            if preview["local_command"] == "working" {
                assert_eq!(preview["turn_id"], TURN);
                assert_eq!(preview["text"], "early reply");
                assert!(!preview.to_string().contains("hidden local"));
                break;
            }
            assert!(
                Instant::now() < deadline,
                "No verified preview before completion: {preview}"
            );
            thread::sleep(Duration::from_millis(20));
        }
        app.local_deny.store(true, Ordering::Release);
        let events = poll_until(&attached, "completed");
        let text = events.to_string();
        assert!(!text.contains("hidden local"));
        assert!(!text.contains("private chain"));
        let completed = events["events"].as_array().unwrap().last().unwrap();
        assert_eq!(completed["event"]["text"], "early reply");
        assert_eq!(completed["event"]["local_command"], "complete");
        assert!(record(&path)["preview"].is_null());
    }

    #[test]
    fn lost_start_receipt_stays_unknown_without_replay() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let external = App::spawn(ReplyMode::LostStart);
        add(config.path(), workspace.path(), &external.home);
        let offer = success(share(config.path(), &external.socket, REQUESTED));
        let attached = success(
            bridge(config.path())
                .args(["connect", offer["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let id = attached["session_id"].as_str().unwrap();
        let _cleanup = ExternalConnection {
            config: config.path(),
            id,
        };
        let path = record_path(config.path(), id);
        let attached = record(&path);
        let send = json!({"type":"dispatch","command":{"type":"send","id":COMMAND,"turn_id":TURN,"text":"never replay"}});
        assert_eq!(
            request(&attached, send.clone())["event"]["type"],
            "accepted"
        );
        poll_until(&attached, "outcome_unknown");
        assert_eq!(record(&path)["pending"]["stage"], "outcome_unknown");
        assert_eq!(request(&attached, send)["event"]["type"], "outcome_unknown");
        // A newly invoked CLI observes the stopped adapter and the same pending command.
        let current = success(bridge(config.path()).arg("status").output().unwrap());
        assert_eq!(current["sessions"][0]["state"], "reconnect_required");
        assert_eq!(current["sessions"][0]["outcome_unknown"], true);
        let sibling = success(share(config.path(), &external.socket, SIBLING));
        let sibling = success(
            bridge(config.path())
                .args(["connect", sibling["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let sibling_id = sibling["session_id"].as_str().unwrap();
        let _sibling_cleanup = ExternalConnection {
            config: config.path(),
            id: sibling_id,
        };
        let sibling = record(&record_path(config.path(), sibling_id));

        external.recovery_gate.hold.store(true, Ordering::Release);
        let repairing = bridge(config.path())
            .args(["recover", id])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !external.recovery_gate.waiting.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "recovery did not connect to the native source"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let sibling_reply = request(&sibling, json!({"type":"poll","ack":0}));
        assert_eq!(sibling_reply["type"], "events");
        assert!(external.recovery_gate.waiting.load(Ordering::Acquire));
        external.recovery_gate.hold.store(false, Ordering::Release);
        let repaired = success(repairing.wait_with_output().unwrap());
        assert_eq!(repaired["state"], "ready");
        let repaired_record = record(&path);
        assert_eq!(
            repaired_record["control"], attached["control"],
            "same worker"
        );
        assert_eq!(
            repaired_record["source"], attached["source"],
            "same native source"
        );
        assert!(repaired_record["pending"].is_null());
        assert_eq!(
            external
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call["method"] == "thread/queue/start")
                .count(),
            1
        );
        let disconnected = success(
            bridge(config.path())
                .args(["disconnect", id])
                .output()
                .unwrap(),
        );
        assert_eq!(disconnected["state"], "disconnected");
        assert!(!external.killed());
    }

    #[test]
    fn selection_rejects_wrong_profile_and_replaced_socket() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let app = App::spawn(ReplyMode::Normal);
        let bad_home = app.root.path().join("other");
        fs::create_dir(&bad_home).unwrap();
        add(config.path(), workspace.path(), &bad_home);
        assert_eq!(
            error(share(config.path(), &app.socket, REQUESTED))["code"],
            "profile_unverified"
        );
        success(
            bridge(config.path())
                .args(["agent", "update", "research", "--codex-home"])
                .arg(&app.home)
                .output()
                .unwrap(),
        );
        assert_eq!(
            error(share(config.path(), &app.socket, "missing"))["code"],
            "reconnect_required"
        );
        let offer = success(share(config.path(), &app.socket, REQUESTED));
        fs::remove_file(&app.socket).unwrap();
        let replacement = UnixListener::bind(&app.socket).unwrap();
        replacement.set_nonblocking(true).unwrap();
        assert_eq!(
            error(
                bridge(config.path())
                    .args(["connect", offer["id"].as_str().unwrap()])
                    .output()
                    .unwrap()
            )["code"],
            "reconnect_required"
        );
        assert_eq!(
            replacement.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
