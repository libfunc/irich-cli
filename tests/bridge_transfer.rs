#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;

#[test]
fn a_tool_process_without_a_selected_chat_cannot_open_a_transfer() {
    use std::os::unix::fs::PermissionsExt;
    let state = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_irich"))
        .env("IRICH_CONFIG_DIR", state.path())
        .args([
            "--json",
            "bridge",
            "claude-channel",
            state.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "channel_unavailable");
}

#[test]
fn transfer_permits_have_separate_direction_size_and_address() {
    let examples: serde_json::Value =
        serde_json::from_str(include_str!("../contracts/connected/examples.json")).unwrap();
    let permit = &examples["transfer_permit"];
    let request = &examples["upload_request"];
    assert_eq!(
        permit["payload"]["direction"],
        request["payload"]["direction"]
    );
    assert_eq!(permit["request_id"], request["request_id"]);
    assert_eq!(permit["session_id"], request["session_id"]);
    assert!(permit["payload"]["max_bytes"].is_string());
    assert!(request["payload"].get("permit").is_none());
    assert!(request["payload"].get("path").is_none());
}

#[test]
fn a_file_permit_request_rejects_local_path_and_invalid_digest() {
    use serde_json::{Value, json};
    let schema: Value =
        serde_json::from_str(include_str!("../contracts/connected/schema.json")).unwrap();
    let examples: Value =
        serde_json::from_str(include_str!("../contracts/connected/examples.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&examples));
    let mut local_path = examples.clone();
    local_path["upload_request"]["payload"]["path"] = json!("/tmp/model-chosen-file.csv");
    assert!(!validator.is_valid(&local_path));
    let mut wrong_digest = examples;
    wrong_digest["upload_request"]["payload"]["sha256"] = json!("not-a-digest");
    assert!(!validator.is_valid(&wrong_digest));
}
