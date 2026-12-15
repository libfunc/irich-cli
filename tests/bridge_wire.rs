#![cfg(any(target_os = "linux", target_os = "macos"))]

use mockito::{Matcher, Server};
use serde_json::{Value, json};
use std::{
    path::Path,
    process::{Command, Output},
};

const PAIR_SECRET: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
#[cfg(target_os = "linux")]
const DEVICE_ID: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
#[cfg(target_os = "linux")]
const DEVICE_SECRET: &str = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg";

fn cli(dir: &Path, origin: &str, profile: &str, args: &[&str]) -> Output {
    cli_command(dir, origin, profile)
        .args(args)
        .output()
        .unwrap()
}

fn cli_command(dir: &Path, origin: &str, profile: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_irich"));
    command
        .env_remove("IRICH_TEST_SESSION_URL")
        .env_remove("IRICH_CONNECTED_TEST_VAULT")
        .env("IRICH_CONFIG_DIR", dir)
        .args(["--origin", origin, "--profile", profile, "--json", "bridge"]);
    command
}

#[test]
#[ignore = "Prints the debug CLI binary path for the i.rich live acceptance harness"]
#[cfg(debug_assertions)]
fn print_connected_test_cli() {
    println!("{}", env!("CARGO_BIN_EXE_irich"));
}

#[test]
#[cfg(debug_assertions)]
fn connected_test_vault_requires_an_isolated_localhost_profile() {
    let dir = tempfile::tempdir().unwrap();
    for (origin, profile, opt_in) in [
        ("https://i.rich", "connected-test-wire", "1"),
        ("https://localhost:8443", "default", "1"),
        ("https://localhost:8443", "connected-test-wire", "false"),
    ] {
        let output = cli_command(dir.path(), origin, profile)
            .env("IRICH_CONNECTED_TEST_VAULT", opt_in)
            .arg("status")
            .output()
            .unwrap();
        let error: Value = serde_json::from_slice(&output.stderr).unwrap_or_else(|_| {
            panic!("{origin} {profile} accepted an invalid fixture configuration")
        });
        assert_eq!(error["code"], "credential_store_unavailable");
    }

    let origin = "https://localhost:8443";
    let profile = "connected-test-wire";
    let output = cli_command(dir.path(), origin, profile)
        .env("IRICH_CONNECTED_TEST_VAULT", "1")
        .arg("status")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
}

#[test]
#[cfg(not(debug_assertions))]
fn release_rejects_the_connected_test_vault_before_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::new();
    let origin = server.url();
    let start = server
        .mock("POST", "/api/connected/pair/start")
        .expect(0)
        .create();

    for opt_in in ["1", ""] {
        let output = cli_command(dir.path(), &origin, "connected-test-wire")
            .env("IRICH_CONNECTED_TEST_VAULT", opt_in)
            .args(["pair", "--account", "fixture-account"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            error["message"],
            "The Connected test vault requires a debug CLI."
        );
    }
    start.assert();

    let status = cli(dir.path(), &origin, "connected-test-wire", &["status"]);
    assert!(status.status.success(), "{:?}", status.stderr);
}

#[cfg(target_os = "linux")]
fn response(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
#[cfg(target_os = "linux")]
fn pairing_requires_exact_account_and_keeps_profiles_and_origins_separate() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::new();
    let origin = server.url();
    let start = server.mock("POST", "/api/connected/pair/start")
        .match_body(Matcher::PartialJson(json!({"major":1,"minor":0,"name":"Fixture"})))
        .with_header("content-type", "application/json")
        .with_body(json!({"major":1,"minor":0,"code":"AB34HJ79","pairing_secret":PAIR_SECRET,
            "verification_uri":format!("{origin}/agents"),"expires_in_seconds":600,"poll_interval_seconds":1}).to_string())
        .expect(2)
        .create();
    let poll = server
        .mock("POST", "/api/connected/pair/poll")
        .match_body(Matcher::Json(json!({"pairing_secret":PAIR_SECRET})))
        .with_header("content-type", "application/json")
        .with_body(
            json!({"state":"approved","account":{"id":"fixture-account","label":"i.rich Fixture"},
            "device":{"name":"Fixture","os":"linux","version":env!("CARGO_PKG_VERSION")}})
            .to_string(),
        )
        .expect(2)
        .create();
    let confirm = server
        .mock("POST", "/api/connected/pair/confirm")
        .match_body(Matcher::Json(
            json!({"account_id":"fixture-account","pairing_secret":PAIR_SECRET,"approve":true}),
        ))
        .with_header("content-type", "application/json")
        .with_body(
            json!({"state":"paired","device_id":DEVICE_ID,"device_secret":DEVICE_SECRET})
                .to_string(),
        )
        .expect(1)
        .create();

    let rejected = cli(
        dir.path(),
        &origin,
        "alpha",
        &[
            "pair",
            "--label",
            "Fixture",
            "--storage",
            "file",
            "--account",
            "other-account",
        ],
    );
    assert!(!rejected.status.success());
    let paired = cli(
        dir.path(),
        &origin,
        "alpha",
        &[
            "pair",
            "--label",
            "Fixture",
            "--storage",
            "file",
            "--account",
            "fixture-account",
        ],
    );
    assert_eq!(response(&paired)["device_id"], DEVICE_ID);
    for output in [rejected, paired] {
        for bytes in [output.stdout, output.stderr] {
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(DEVICE_SECRET));
            assert!(!text.contains(PAIR_SECRET));
        }
    }
    let other = Server::new();
    assert_eq!(
        response(&cli(dir.path(), &origin, "alpha", &["status"]))["device"]["device_id"],
        DEVICE_ID
    );
    assert_eq!(
        response(&cli(dir.path(), &origin, "beta", &["status"]))["device"],
        Value::Null
    );
    assert_eq!(
        response(&cli(dir.path(), &other.url(), "alpha", &["status"]))["device"],
        Value::Null
    );
    start.assert();
    poll.assert();
    confirm.assert();
}

#[test]
fn declines_an_unexpected_account_without_sending_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::new();
    let origin = server.url();
    let start = server.mock("POST", "/api/connected/pair/start")
        .match_body(Matcher::PartialJson(json!({"major":1,"minor":0,"name":"Fixture"})))
        .with_body(json!({"major":1,"minor":0,"code":"AB34HJ79","pairing_secret":PAIR_SECRET,
            "verification_uri":format!("{origin}/agents"),"expires_in_seconds":600,"poll_interval_seconds":1}).to_string())
        .expect(1).create();
    let poll = server.mock("POST", "/api/connected/pair/poll")
        .match_body(Matcher::Json(json!({"pairing_secret":PAIR_SECRET})))
        .with_body(json!({"state":"approved","account":{"id":"fixture-account","label":"Fixture"},
            "device":{"name":"Fixture","os":std::env::consts::OS,"version":env!("CARGO_PKG_VERSION")}}).to_string())
        .expect(1).create();
    let confirm = server
        .mock("POST", "/api/connected/pair/confirm")
        .expect(0)
        .create();
    let outcome = cli(
        dir.path(),
        &origin,
        "test",
        &["pair", "--label", "Fixture", "--account", "different"],
    );
    assert!(!outcome.status.success());
    let stderr = String::from_utf8(outcome.stderr).unwrap();
    assert!(stderr.contains("account_mismatch"), "{stderr}");
    assert!(!stderr.contains(PAIR_SECRET));
    start.assert();
    poll.assert();
    confirm.assert();
}

#[test]
fn checked_in_protocol_examples_follow_the_server_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../contracts/connected/schema.json")).unwrap();
    let examples: Value =
        serde_json::from_str(include_str!("../contracts/connected/examples.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(
        validator.is_valid(&examples),
        "{:?}",
        validator.iter_errors(&examples).collect::<Vec<_>>()
    );
    let mut other_adapter = examples.clone();
    other_adapter["agent_catalog"]["payload"]["agents"][0]["harness"] = json!("fixture_adapter");
    assert!(validator.is_valid(&other_adapter));
    other_adapter["bridge_welcome"]["payload"]["bindings"][0]["revision"] = json!(1);
    assert!(!validator.is_valid(&other_adapter));
}

#[test]
fn terminal_only_receipt_keeps_the_original_approval_address() {
    let examples: Value =
        serde_json::from_str(include_str!("../contracts/connected/examples.json")).unwrap();
    let decision = &examples["decide_approval"];
    let receipt = &examples["continue_in_terminal"];
    let card = &examples["approval_continue_in_terminal"]["approval"];
    assert_eq!(receipt["type"], "command_stage");
    assert_eq!(receipt["payload"]["command_id"], decision["id"]);
    assert_eq!(receipt["payload"]["stage"], "continue_in_terminal");
    assert_eq!(receipt["session_id"], decision["session_id"]);
    assert_eq!(receipt["generation"], decision["generation"]);
    assert_eq!(receipt["turn_id"], card["turn_id"]);
    assert_eq!(receipt["request_id"], card["request_id"]);
    assert_eq!(card["status"], "continue_in_terminal");
}

#[test]
#[cfg(target_os = "linux")]
fn reconnect_replays_pending_catalog_before_withdrawing_a_removed_agent() {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        net::{TcpListener, TcpStream},
        os::unix::fs::OpenOptionsExt,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    use tungstenite::{Message, WebSocket};

    fn read(ws: &mut WebSocket<TcpStream>) -> Value {
        let message = ws.read().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    fn send(ws: &mut WebSocket<TcpStream>, id: &Value, kind: &str, payload: Value) {
        ws.send(Message::text(
            json!({"id":id,"major":1,"minor":0,"type":kind,"payload":payload}).to_string(),
        ))
        .unwrap();
    }

    let state = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    response(&cli(state.path(), &origin, "fixture", &["status"]));
    let folder = fs::read_dir(state.path().join("bridge"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let write_state = |name: &str, value: Value| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(folder.join(name))
            .unwrap();
        write!(file, "{value}").unwrap();
    };
    write_state(
        "device.json",
        json!({"id":DEVICE_ID,"account":"Fixture","storage":"file"}),
    );
    write_state("device.secret", json!(DEVICE_SECRET));

    let examples: Value =
        serde_json::from_str(include_str!("../contracts/connected/examples.json")).unwrap();
    let mut pending = examples["agent_catalog"].clone();
    let agent = pending["payload"]["agents"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    pending["payload"]["agents"][0]["profile_revision"] = json!("2");
    write_state(
        "relay.json",
        json!({
            "device":DEVICE_ID,"sessions":{},"commands":{},
            "outbox":[{"frame":pending,"position":null}],"acknowledged_agents":{(agent.clone()):1}
        }),
    );

    let server = thread::spawn(move || {
        for attempt in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            let hello = read(&mut ws);
            assert_eq!(hello["type"], "bridge_hello");
            send(
                &mut ws,
                &hello["id"],
                "bridge_welcome",
                json!({"bindings":[],"pending":[]}),
            );
            assert_eq!(read(&mut ws), pending);
            if attempt == 0 {
                // Drop the write before the server commits revision two.
                continue;
            }
            let reconcile = read(&mut ws);
            assert_eq!(reconcile["type"], "bridge_reconcile");
            send(
                &mut ws,
                &reconcile["id"],
                "event_receipt",
                json!({"id":pending["id"],"replay":false}),
            );
            send(&mut ws, &reconcile["id"], "bridge_ready", json!({}));
            let removal = read(&mut ws);
            assert_eq!(removal["type"], "agent_removed");
            assert_eq!(
                removal["payload"],
                json!({"id":agent,"profile_revision":"2"})
            );
            send(
                &mut ws,
                &reconcile["id"],
                "event_receipt",
                json!({"id":removal["id"],"replay":false}),
            );
            send(
                &mut ws,
                &reconcile["id"],
                "error",
                json!({"code":"connected_disabled","message":"fixture complete"}),
            );
        }
    });
    let mut device = cli_command(state.path(), &origin, "fixture")
        .arg("run")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    while device.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    if device.try_wait().unwrap().is_none() {
        device.kill().unwrap();
        let output = device.wait_with_output().unwrap();
        panic!(
            "The device failed to complete reconciliation: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let result = device.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(!result.status.success());
    let error: Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(error["code"], "connected_disabled");
    let stored: Value =
        serde_json::from_slice(&fs::read(folder.join("relay.json")).unwrap()).unwrap();
    assert_eq!(stored["outbox"], json!([]));
    assert_eq!(stored["acknowledged_agents"], json!({}));
}
