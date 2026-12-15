#![allow(dead_code)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Output, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

pub const SESSION: &str = "41f606d4-e935-4485-9a9a-e54601616dcc";
pub const TURN: &str = "AAAAAAAAAAAAAAAAAAAAAg";
pub const REQUEST: &str = "AAAAAAAAAAAAAAAAAAAAAQ";

pub struct Harness {
    root: tempfile::TempDir,
    pub config: PathBuf,
    pub home: PathBuf,
    pub workspace: PathBuf,
    child: Child,
    input: ChildStdin,
    output: Receiver<Value>,
    launch_log: PathBuf,
}

impl Harness {
    pub fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("ic-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let directory = root.path().canonicalize().unwrap();
        let config = directory.join("cli");
        let home = directory.join("claude");
        let workspace = directory.join("workspace");
        fs::create_dir(&config).unwrap();
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        fs::create_dir(home.join("sessions")).unwrap();
        fs::create_dir(&workspace).unwrap();
        let launch_log = directory.join("launches");
        let launcher = directory.join("claude-fixture");
        let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
        fs::write(
            &launcher,
            format!(
                "#!/bin/sh\nprintf '\n' >> {}\nexec {} \"$@\"\n",
                quote(launch_log.to_str().unwrap()),
                quote(env!("CARGO_BIN_EXE_irich")),
            ),
        )
        .unwrap();
        fs::set_permissions(
            &launcher,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let added = success(
            command(&config)
                .args([
                    "agent",
                    "add",
                    "analyst",
                    "--harness",
                    "claude-code",
                    "--profile-mode",
                    "custom",
                    "--workspace",
                ])
                .arg(&workspace)
                .arg("--claude-home")
                .arg(&home)
                .arg("--binary")
                .arg(&launcher)
                .arg("--claude-development-channel")
                .output()
                .unwrap(),
        );
        let descriptor = directory.join("channel.json");
        fs::write(&descriptor, json!({
            "version":1, "authorization":"test-only-secret", "agent_id":added["id"],
            "profile_revision":1, "claude_home":home, "workspace":workspace,
            "thread_id":SESSION, "profile":"custom", "development":true, "server_name":"irich", "resumed":false,
        }).to_string()).unwrap();
        fs::set_permissions(
            descriptor,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        let mut child = Command::new(launcher)
            .args(["--json", "bridge", "claude-channel"])
            .arg(&directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, output) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut result = Self {
            root,
            config,
            home,
            workspace,
            child,
            input,
            output,
            launch_log,
        };
        result.metadata(SESSION, "idle");
        result.send(json!({
            "jsonrpc":"2.0", "id":1, "method":"initialize",
            "params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"claude-code","version":"2.1.331"}}
        }));
        let init = result.recv();
        assert_eq!(
            init["result"]["capabilities"]["experimental"]["claude/channel"],
            json!({})
        );
        assert!(
            init["result"]["capabilities"]["experimental"]
                .get("claude/channel/permission")
                .is_none()
        );
        result.send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}));
        result.send(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}));
        assert_eq!(
            result.recv()["result"]["tools"].as_array().unwrap().len(),
            2
        );
        result
    }

    pub fn metadata(&self, session: &str, status: &str) {
        let pid = std::process::id();
        fs::write(
            self.home.join("sessions").join(format!("{pid}.json")),
            json!({
                "pid":pid, "sessionId":session, "cwd":self.workspace,
                "kind":"interactive", "version":"2.1.331", "status":status,
            })
            .to_string(),
        )
        .unwrap();
    }

    pub fn allow_channel(&self) {
        fs::write(
            self.root.path().join("claude-startup.log"),
            "2026-12-15T12:00:00Z [DEBUG] MCP server \"irich\": Channel notifications registered\n",
        )
        .unwrap();
    }

    pub fn send(&mut self, message: Value) {
        writeln!(&mut self.input, "{message}").unwrap();
    }

    pub fn channel_request(&self, message: Value) -> Value {
        let mut stream = UnixStream::connect(self.root.path().join("channel.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        writeln!(stream, "{message}").unwrap();
        let mut response = String::new();
        BufReader::new(stream).read_line(&mut response).unwrap();
        serde_json::from_str(&response).unwrap()
    }

    pub fn recv(&self) -> Value {
        self.output.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    pub fn silence(&self) {
        assert!(
            self.output
                .recv_timeout(Duration::from_millis(150))
                .is_err()
        );
    }

    pub fn launch_count(&self) -> usize {
        fs::read_to_string(&self.launch_log)
            .unwrap()
            .lines()
            .count()
    }

    pub fn share(&self, thread: &str) -> Output {
        command(&self.config)
            .args([
                "share", "--agent", "analyst", "--thread", thread, "--socket",
            ])
            .arg(self.root.path().join("channel.sock"))
            .output()
            .unwrap()
    }

    pub fn connect(&self) -> Session {
        let offer = success(self.share(SESSION));
        let outcome = success(
            command(&self.config)
                .args(["connect", offer["id"].as_str().unwrap()])
                .output()
                .unwrap(),
        );
        let id = outcome["session_id"].as_str().unwrap().to_owned();
        let profile = fs::read_dir(self.config.join("bridge"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        Session {
            config: self.config.clone(),
            path: profile.join("sessions").join(&id).join("record.json"),
            id,
        }
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.kill();
    }
}

pub struct Session {
    pub config: PathBuf,
    pub id: String,
    pub path: PathBuf,
}

impl Session {
    pub fn record(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.path).unwrap()).unwrap()
    }

    pub fn send(&self) -> Value {
        self.request(json!({"type":"dispatch","command":{
            "type":"send","id":REQUEST,"turn_id":TURN,"text":"private remote question"
        }}))
    }

    pub fn request(&self, mut payload: Value) -> Value {
        let record = self.record();
        payload["version"] = record["version"].clone();
        payload["context"] = record["context"].clone();
        payload["binding"] = record["binding"].clone();
        payload["instance"] = record["control"]["instance"].clone();
        payload["authorization"] = record["authorization"].clone();
        let socket = record["control"]["socket"]["path"].as_str().unwrap();
        let mut stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        writeln!(stream, "{payload}").unwrap();
        let mut response = String::new();
        BufReader::new(stream).read_line(&mut response).unwrap();
        serde_json::from_str(&response).unwrap()
    }

    pub fn wait_for(&self, expected: &str) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let response = self.request(json!({"type":"poll","ack":0}));
            let events = response["events"].as_array().unwrap();
            if events.iter().any(|item| item["event"]["type"] == expected) {
                return events.clone();
            }
            assert!(Instant::now() < deadline, "Missing {expected}: {events:?}");
            thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn recover(&self) -> Value {
        success(
            command(&self.config)
                .args(["recover", &self.id])
                .output()
                .unwrap(),
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = command(&self.config)
            .args(["disconnect", &self.id])
            .output();
    }
}

pub fn command(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_irich"));
    command
        .env("IRICH_CONFIG_DIR", config)
        .args(["--json", "bridge"]);
    command
}

#[track_caller]
pub fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
