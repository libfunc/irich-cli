#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::Value;
use std::{path::Path, process::Command};

fn bridge(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_irich"));
    command.env("IRICH_CONFIG_DIR", config).args(["--json", "bridge"]);
    command
}

#[test]
fn agent_alias_survives_config_updates_and_origins_do_not_share_settings() {
    let config = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let executable = env!("CARGO_BIN_EXE_irich");
    let created = bridge(config.path())
        .args(["agent", "add", "research", "--harness", "codex", "--workspace"])
        .arg(workspace.path())
        .args(["--binary", executable, "--profile-mode", "custom"])
        .output()
        .unwrap();
    assert!(created.status.success(), "{}", String::from_utf8_lossy(&created.stderr));
    let created: Value = serde_json::from_slice(&created.stdout).unwrap();

    let updated = bridge(config.path())
        .args(["agent", "update", "research", "--name", "Research Lab"])
        .output()
        .unwrap();
    assert!(updated.status.success(), "{}", String::from_utf8_lossy(&updated.stderr));
    let updated: Value = serde_json::from_slice(&updated.stdout).unwrap();
    assert_eq!(created["id"], updated["id"]);
    assert_eq!(updated["name"], "Research Lab");

    let other = bridge(config.path())
        .args(["--origin", "https://example.com", "agent", "list"])
        .output()
        .unwrap();
    assert!(other.status.success(), "{}", String::from_utf8_lossy(&other.stderr));
    assert_eq!(serde_json::from_slice::<Value>(&other.stdout).unwrap()["items"], serde_json::json!([]));
}
