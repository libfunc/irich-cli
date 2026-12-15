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
    Command::new(env!("CARGO_BIN_EXE_irich"))
        .env_remove("IRICH_TEST_SESSION_URL")
        .env("IRICH_CONFIG_DIR", dir)
        .args(["--origin", origin, "--profile", profile, "--json", "bridge"])
        .args(args)
        .output()
        .unwrap()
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
