#![cfg(any(target_os = "linux", target_os = "macos"))]

#[path = "support/claude.rs"]
mod support;

use serde_json::json;
use support::Harness;

#[test]
fn recovers_a_live_channel_after_worker_loss_without_replaying() {
    let harness = Harness::new();
    harness.allow_channel();
    let session = harness.connect();
    assert_eq!(session.send()["event"]["type"], "accepted");
    assert_eq!(harness.recv()["method"], "notifications/claude/channel");
    let record = session.record();
    let pid = record["control"]["process"]["pid"].as_i64().unwrap();
    let status = std::process::Command::new("/bin/kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());

    assert_eq!(session.recover()["state"], "ready");
    let recovered = session.record();
    assert_eq!(recovered["source"], record["source"]);
    assert_ne!(
        recovered["control"]["instance"],
        record["control"]["instance"]
    );
    let after_uncertain = session.send()["event"]["type"].as_str().unwrap().to_owned();
    assert_eq!(after_uncertain, "outcome_unknown");
    assert_eq!(harness.launch_count(), 1);
    let unknown = session.wait_for("outcome_unknown");
    assert_eq!(
        session.request(json!({"type":"poll","ack":unknown.last().unwrap()["position"]}))["events"],
        json!([])
    );
    harness.silence();
    // The first request may still complete in the original terminal. Its reply
    // cannot enter this binding after explicit recovery released its slot.
    let second = session.request(json!({"type":"dispatch","command":{
        "type":"send", "id":"AAAAAAAAAAAAAAAAAAAAAw", "turn_id":"AAAAAAAAAAAAAAAAAAAABA",
        "text":"new request after explicit recovery"
    }}));
    assert_eq!(second["event"]["type"], "accepted");
    assert_eq!(
        harness.recv()["params"]["content"],
        "new request after explicit recovery"
    );
    assert_eq!(session.send()["event"]["type"], "outcome_unknown");
}
