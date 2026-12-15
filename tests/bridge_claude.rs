#![cfg(any(target_os = "linux", target_os = "macos"))]

#[path = "support/claude.rs"]
mod support;

use serde_json::{Value, json};
use support::{Harness, SESSION};

#[test]
fn channels_require_exact_native_registration_and_explicit_reply() {
    let mut harness = Harness::new();
    // A successful MCP handshake without admitted channel is insufficient.
    assert!(!harness.share(SESSION).status.success());
    harness.allow_channel();
    harness.metadata("1c123d45-1234-4567-9876-001234567890", "idle");
    assert!(!harness.share(SESSION).status.success());
    harness.metadata(SESSION, "idle");
    let session = harness.connect();
    assert_eq!(session.send()["event"]["type"], "accepted");
    let message = harness.recv();
    assert_eq!(message["method"], "notifications/claude/channel");
    assert_eq!(message["params"]["content"], "private remote question");
    let reply_id = &message["params"]["meta"]["reply_id"];
    assert!(reply_id.is_string());
    assert_eq!(session.send()["event"]["type"], "accepted");
    harness.silence();

    harness.send(
        json!({"jsonrpc":"2.0", "id":3,"method":"tools/call","params":{
            "name":"reply","arguments":{"reply_id":"local-or-stale", "text":"local reply"}
        }}),
    );
    assert_eq!(harness.recv()["result"]["isError"], true);
    harness.send(json!({
        "jsonrpc":"2.0", "method":"notifications/claude/channel/permission_request",
        "params":{"request_id":"abcde","tool_name":"Bash","description":"local only","input_preview":"private"}
    }));
    harness.send(
        json!({"jsonrpc":"2.0", "id":4,"method":"tools/call","params":{
            "name":"acknowledge","arguments":{"reply_id":reply_id}
        }}),
    );
    assert_eq!(harness.recv()["result"]["isError"], false);
    session.wait_for("started");
    assert_eq!(session.send()["event"]["type"], "started");
    let decision = session.request(json!({"type":"dispatch","command":{
        "type":"approval_decision", "id":"AAAAAAAAAAAAAAAAAAAAAw", "turn_id":support::TURN,
        "request_id":"AAAAAAAAAAAAAAAAAAAABA", "request_fingerprint":"unattributed",
        "decision":"allow_once"
    }}));
    assert_eq!(decision["event"]["type"], "continue_in_terminal");
    harness.silence();
    let remote_reply = "verified remote reply";
    for (id, failed) in [(5, false), (6, true)] {
        harness.send(
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"reply","arguments":{"reply_id":reply_id,"text":remote_reply}
            }}),
        );
        assert_eq!(harness.recv()["result"]["isError"], failed);
    }
    let deliveries = session.wait_for("completed");
    let replies: Vec<_> = deliveries
        .iter()
        .filter(|entry| entry["event"]["type"] == "completed")
        .map(|entry| entry["event"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(replies, [remote_reply]);
    assert_eq!(harness.launch_count(), 1);
    let unattributed_approval = deliveries
        .iter()
        .find(|entry| entry["event"]["type"] == "approval_requested");
    assert!(unattributed_approval.is_none());
    assert_eq!(session.send()["event"]["type"], "completed");
    let ack = &deliveries.last().unwrap()["position"];
    assert_eq!(
        session.request(json!({"type":"poll","ack":ack}))["events"],
        json!([])
    );
    assert_eq!(session.send()["event"]["type"], "completed_receipt");
    assert_eq!(
        session.record()["source"]["thread_id"],
        Value::from(SESSION)
    );
}

#[test]
fn claude_offer_describes_configured_mcp_without_claiming_live_tools() {
    let harness = Harness::new();
    harness.allow_channel();
    let unknown = support::success(harness.share(SESSION));
    assert_eq!(unknown["mcp"], json!({"scope":"unknown"}));
    let config = harness.home.join(".claude.json");
    std::fs::write(
        config,
        json!({"mcpServers":{"secret-server-sentinel":{
            "type":"stdio","command":"/private/credential/path","args":["secret-argument-sentinel"]
        }}})
        .to_string(),
    )
    .unwrap();
    let configured = support::success(harness.share(SESSION));
    assert_eq!(
        configured["mcp"],
        json!({"scope":"configuration","servers_configured":true})
    );
    assert!(!configured.to_string().contains("sentinel"));
    assert!(!configured.to_string().contains("/private"));
    assert_eq!(harness.launch_count(), 1);
}
