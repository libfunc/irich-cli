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
fn claude_delivers_full_website_turn_with_context() {
    let mut harness = Harness::new();
    harness.allow_channel();
    let session = harness.connect();
    let question = "a\"\\\u{1}".repeat(8 * 1024);
    let draft = "b\"\\\u{1}".repeat(8 * 1024);
    let references = json!(vec![
        json!({"kind":"wallet","address":"So11111111111111111111111111111111111111112"});
        16
    ]);
    let context = json!({"references":references,"draft":{"kind":"board","text":draft}});
    let text = format!("{question}\n\ni.rich references (data): {context}");
    assert_eq!(question.len(), 32 * 1024);
    assert_eq!(draft.len(), 32 * 1024);
    assert_eq!(
        send_turn(&session, support::REQUEST, support::TURN, &text)["event"]["type"],
        "accepted"
    );
    finish_turn(&mut harness, &session, &text);
}

#[test]
fn claude_local_rejection_allows_the_next_turn_on_the_same_channel() {
    let mut harness = Harness::new();
    harness.allow_channel();
    let session = harness.connect();
    // The private request fits exactly, but the MCP notification's envelope
    // would exceed the same frame limit after JSON escaping.
    let mut delivery = json!({
        "authorization":"test-only-secret","type":"deliver","command_id":support::REQUEST,"text":""
    });
    let remaining = 2 * 1024 * 1024 - 1 - delivery.to_string().len();
    let text = "\u{1}".repeat(remaining / 6) + &"x".repeat(remaining % 6);
    assert!(text.len() < 1024 * 1024);
    delivery["text"] = json!(text);
    assert_eq!(harness.channel_request(delivery)["type"], "rejected");
    let text = "x".repeat(1024 * 1024 + 1);
    let rejected = send_turn(&session, support::REQUEST, support::TURN, &text);
    assert_eq!(rejected["event"]["type"], "rejected");
    assert_eq!(rejected["event"]["id"], support::REQUEST);
    let deliveries = session.wait_for("rejected");
    assert_eq!(deliveries.last().unwrap()["event"], rejected["event"]);
    harness.silence();
    acknowledge(&session, &deliveries);
    assert!(session.record()["pending"].is_null());
    assert_eq!(session.record()["stage"], "ready");
    assert_eq!(
        send_turn(&session, support::REQUEST, support::TURN, "retry")["event"]["type"],
        "completed_receipt"
    );
    assert_eq!(
        send_turn(
            &session,
            "AAAAAAAAAAAAAAAAAAAAAw",
            "AAAAAAAAAAAAAAAAAAAABA",
            "next question"
        )["event"]["type"],
        "accepted"
    );
    finish_turn(&mut harness, &session, "next question");
    assert_eq!(harness.launch_count(), 1);
}

fn send_turn(session: &support::Session, id: &str, turn: &str, text: &str) -> Value {
    session.request(json!({"type":"dispatch","command":{
        "type":"send","id":id,"turn_id":turn,"text":text
    }}))
}

fn finish_turn(harness: &mut Harness, session: &support::Session, text: &str) {
    let message = harness.recv();
    assert_eq!(message["method"], "notifications/claude/channel");
    assert_eq!(message["params"]["content"].as_str(), Some(text));
    harness.send(json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
        "name":"reply","arguments":{"reply_id":message["params"]["meta"]["reply_id"],"text":"fixture reply"}
    }}));
    assert_eq!(harness.recv()["result"]["isError"], false);
    let deliveries = session.wait_for("completed");
    assert_eq!(deliveries.last().unwrap()["event"]["status"], "completed");
    acknowledge(session, &deliveries);
}

fn acknowledge(session: &support::Session, deliveries: &[Value]) {
    let ack = &deliveries.last().unwrap()["position"];
    assert_eq!(
        session.request(json!({"type":"poll","ack":ack}))["events"],
        json!([])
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
