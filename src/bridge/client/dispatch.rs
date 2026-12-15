//! Session reconciliation, catalog publication and command dispatch for one relay lease.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Address, BridgeClient, Connection, Frame, Pending, RelayBinding, Welcome, counter, server_error,
};
use crate::{
    api::{Error, Result},
    bridge::{
        adapters::{self, Capabilities},
        config::{AgentConfig, ProfileMode, StateDir},
        delivery::{CommandAddress, Outgoing, RelayJournal, RelaySession, addressed, command_key},
        journal::{self, Binding, SessionRecord, Stage},
        pair::DeviceIdentity,
        session::{SessionCommand, SessionEvent},
        tools,
    },
};

pub(in crate::bridge) fn drive(
    client: &BridgeClient<'_>,
    identity: &DeviceIdentity,
    journal: &mut RelayJournal,
    socket: &mut Connection,
) -> Result<()> {
    socket.send(&Frame::new("bridge_hello", json!({}))?)?;
    let Welcome {
        mut bindings,
        pending,
    } = socket.initial("bridge_welcome")?.data()?;
    validate_bindings(&bindings)?;
    for entry in &journal.outbox {
        socket.send(&entry.frame)?;
    }
    for frame in journal.project_spool(client.state, &bindings)? {
        socket.send(&frame)?;
    }
    // Receipts for the replayed outbox can arrive before bridge_ready.
    let mut dispositions = Vec::with_capacity(pending.len());
    let mut missing = Vec::new();
    for item in &pending {
        if !item.address.valid()
            || !journal::valid_id(&item.id)
            || !journal::valid_id(&item.source_id)
        {
            return Err(Error::protocol(
                "The relay returned an invalid pending command.",
            ));
        }
        let local_key = command_key(&item.address.session_id, &item.id);
        let retention = journal
            .commands
            .get(&local_key)
            .is_some_and(|saved| saved.matches(item));
        let source = journal.sessions.get(&item.address.session_id).cloned();
        let proven = source.as_ref().is_some_and(|session| {
            session.source_id == item.source_id
                && client
                    .state
                    .record(&item.address.session_id)
                    .is_ok_and(|record| session.exact(&record, &journal.device))
        });
        let mut queued = journal.outbox.iter().any(|entry| {
            entry.frame.payload["command_id"] == item.id
                && entry.frame.address.as_ref() == Some(&item.address)
        });
        if proven && retention && item.kind == "start_session" {
            queued |= journal.outbox.iter().any(|entry| {
                entry.frame.kind == "session_state"
                    && entry.frame.address.as_ref() == Some(&item.address)
            });
            if !queued
                && client
                    .state
                    .record(&item.address.session_id)
                    .is_ok_and(|record| {
                        record.stage == Stage::Ready
                            && record
                                .source
                                .as_ref()
                                .is_some_and(|source| source.process.is_live())
                            && record
                                .control
                                .as_ref()
                                .is_some_and(|control| control.process.is_live())
                            && client.state.agent_is_current(&record.agent)
                    })
            {
                let ready = addressed(
                    &item.address,
                    None,
                    None,
                    "session_state",
                    json!({"source_id":item.source_id,"status":"ready"}),
                )?;
                journal.enqueue(Outgoing {
                    frame: ready.clone(),
                    position: None,
                })?;
                socket.send(&ready)?;
                queued = true;
            }
        }
        dispositions.push(json!({
            "id": item.id, "session_id":item.address.session_id, "generation":item.address.generation,
            "revision":item.address.revision, "source_id":item.source_id,
            "disposition": if queued || (proven && retention && retained_turn(client.state, item)) {
                "retained"
            } else if journal.intact && !journal.commands.contains_key(&local_key)
                && ((proven && item.kind == "turn")
                    || (item.kind == "start_session" && source.is_none() && bindings.iter().any(|binding|
                        binding.address == item.address && binding.source_id == item.source_id && binding.status == "starting")))
            {
                "not_received"
            } else {
                "outcome_unknown"
            }
        }));
    }
    for binding in &bindings {
        if matches!(
            binding.status.as_str(),
            "ready" | "working" | "awaiting_approval" | "stopping"
        ) && !journal
            .sessions
            .get(&binding.address.session_id)
            .is_some_and(|session| {
                session.same_source(binding)
                    && client
                        .state
                        .record(&binding.address.session_id)
                        .is_ok_and(|record| {
                            session.exact(&record, &journal.device)
                                && record
                                    .source
                                    .as_ref()
                                    .is_some_and(|source| source.process.is_live())
                        })
            })
        {
            missing.push(json!({"session_id":binding.address.session_id,"generation":binding.address.generation,
                "revision":binding.address.revision,"source_id":binding.source_id}));
        }
    }
    socket.send(&Frame::new(
        "bridge_reconcile",
        json!({"commands":dispositions,"missing_sessions":missing}),
    )?)?;
    let handshake = Instant::now() + Duration::from_secs(10);
    loop {
        crate::check_interrupt()?;
        if Instant::now() >= handshake {
            return Err(reconnect_relay());
        }
        let Some(frame) = socket.read()? else {
            continue;
        };
        match frame.kind.as_str() {
            "event_receipt" => journal.receipt(client.state, &frame)?,
            "bridge_ready" if frame.address.is_none() => break,
            "error"
                if journal
                    .outbox
                    .iter()
                    .any(|entry| entry.frame.id == frame.id)
                    && matches!(
                        frame.payload["code"].as_str(),
                        Some(
                            "grant_changed"
                                | "not_found"
                                | "approval_expired"
                                | "source_unavailable"
                        )
                    ) =>
            {
                journal.reject(client.state, &frame)?;
            }
            "error" => return Err(server_error(&frame)),
            _ => return Err(Error::protocol("The relay did not confirm reconciliation.")),
        }
    }
    for session in journal.sessions.values() {
        if !bindings.iter().any(|binding| session.same_source(binding)) {
            drop_local(client.state, &journal.device, session);
        }
    }
    let (catalog_tx, catalog_rx) = mpsc::sync_channel(1);
    let mut next_catalog = Instant::now();
    let mut known_offers = BTreeSet::new();
    let (job_tx, job_rx) = mpsc::channel::<JobResult>();
    let mut jobs = BTreeSet::new();
    let mut tools = tools::BridgeTools::new(client, identity)?;
    tools.set_bindings(&bindings);
    loop {
        crate::check_interrupt()?;
        if Instant::now() >= next_catalog {
            next_catalog = Instant::now() + Duration::from_secs(30);
            let state = client.state.clone();
            let catalog_tx = catalog_tx.clone();
            thread::spawn(move || {
                let _ = catalog_tx.send(catalog(&state));
            });
        }
        if let Ok(catalog) = catalog_rx.try_recv() {
            publish_catalog(client.state, journal, socket, catalog?, &mut known_offers)?;
        }
        for result in job_rx.try_iter() {
            let JobResult {
                command,
                address,
                frames,
            } = result;
            jobs.remove(&address.session_id);
            if command.kind == "start_session"
                && !bindings.iter().any(|binding| binding.address == address)
            {
                if let Some(session) = journal.sessions.get(&address.session_id) {
                    drop_local(client.state, &journal.device, session);
                }
                continue;
            }
            for frame in frames? {
                // Preserve the original revision of any existing operation. The relay
                // rechecks authorization, including its exact stop exception.
                journal.enqueue(Outgoing {
                    frame: frame.clone(),
                    position: None,
                })?;
                socket.send(&frame)?;
            }
            if command.kind == "start_session" {
                tools.set_bindings(&bindings);
            }
        }
        for frame in journal.project_spool(client.state, &bindings)? {
            socket.send(&frame)?;
        }
        tools.poll(socket, journal, &bindings)?;
        let Some(frame) = socket.read()? else {
            continue;
        };
        match frame.kind.as_str() {
            "event_receipt" => {
                if let Some(delivery) = journal
                    .outbox
                    .iter()
                    .find(|entry| frame.payload["id"] == entry.frame.id)
                    && let Some(address) = &delivery.frame.address
                    && let Some(binding) = bindings
                        .iter_mut()
                        .find(|binding| binding.address == *address)
                    && delivery.frame.kind == "turn_result"
                    && binding.turn_id == delivery.frame.turn_id
                {
                    binding.turn_id = None;
                    tools.set_bindings(&bindings);
                }
                journal.receipt(client.state, &frame)?;
            }
            "bridge_bindings" => {
                #[derive(Deserialize)]
                struct Snapshot {
                    bindings: Vec<RelayBinding>,
                }
                let replacement = frame.data::<Snapshot>()?.bindings;
                validate_bindings(&replacement)?;
                drop_withdrawn(client.state, journal, &bindings, &replacement);
                bindings = replacement;
                tools.set_bindings(&bindings);
            }
            "disconnect_session" => {
                if let Some(address) = frame.address.as_ref() {
                    let previous = bindings.clone();
                    bindings.retain(|binding| {
                        binding.address.session_id != address.session_id
                            || binding.address.chat_id != address.chat_id
                            || binding.address.generation != address.generation
                    });
                    tools.set_bindings(&bindings);
                    drop_withdrawn(client.state, journal, &previous, &bindings);
                }
            }
            "start_session"
            | "turn"
            | "interrupt"
            | "stop_session"
            | "session_permissions"
            | "approval_decision" => {
                refresh_command_scope(&mut bindings, &frame)?;
                tools.set_bindings(&bindings);
                receive(
                    client.state,
                    journal,
                    frame,
                    &mut jobs,
                    &job_tx,
                    &bindings,
                    socket,
                )?;
            }
            "error"
                if journal
                    .outbox
                    .iter()
                    .any(|entry| entry.frame.id == frame.id) =>
            {
                let stale = matches!(
                    frame.payload["code"].as_str(),
                    Some("grant_changed" | "not_found" | "approval_expired" | "source_unavailable")
                );
                if stale {
                    journal.reject(client.state, &frame)?;
                } else {
                    return Err(server_error(&frame));
                }
            }
            "error" if frame.address.is_none() && frame.request_id.is_none() => {
                return Err(server_error(&frame));
            }
            "tab_binding" | "tab_route" | "tab_unbind" | "tab_reply" | "tool_catalog"
            | "tool_result" | "transfer_permit" | "error" => tools.receive(frame, &bindings),
            _ => {}
        }
    }
}

fn retained_turn(state: &StateDir, item: &Pending) -> bool {
    state.record(&item.address.session_id).is_ok_and(|record| {
        record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == item.id)
            || record.command_outcomes.contains_key(&item.id)
    })
}

fn validate_bindings(bindings: &[RelayBinding]) -> Result<()> {
    let mut sessions = BTreeSet::new();
    if bindings.len() > 32
        || bindings.iter().any(|b| {
            !b.address.valid()
                || !sessions.insert(&b.address.session_id)
                || !journal::valid_id(&b.agent_id)
                || !journal::valid_id(&b.source_id)
                || counter(&b.history_generation).is_none()
                || (b.seq != "0" && counter(&b.seq).is_none())
                || b.turn_id
                    .as_deref()
                    .is_some_and(|id| !journal::valid_id(id))
        })
    {
        return Err(Error::protocol(
            "The relay returned invalid session bindings.",
        ));
    }
    Ok(())
}

fn drop_withdrawn(
    state: &StateDir,
    journal: &RelayJournal,
    old: &[RelayBinding],
    new: &[RelayBinding],
) {
    for previous in old {
        if new
            .iter()
            .any(|binding| binding.address.session_id == previous.address.session_id)
        {
            continue;
        }
        if let Some(saved) = journal.sessions.get(&previous.address.session_id)
            && saved.same_source(previous)
        {
            drop_local(state, &journal.device, saved);
        }
    }
}

fn refresh_command_scope(bindings: &mut Vec<RelayBinding>, frame: &Frame) -> Result<()> {
    let Some(address) = frame.address.as_ref() else {
        return Ok(());
    };
    let current = bindings
        .iter_mut()
        .find(|binding| binding.address.session_id == address.session_id);
    match (frame.kind.as_str(), current) {
        ("start_session", None) => {
            let data: Start = frame.data()?;
            bindings.push(RelayBinding {
                address: address.clone(),
                agent_id: data.agent_id,
                source_id: data.source_id,
                history_generation: data.history_generation,
                seq: "0".to_owned(),
                status: "starting".to_owned(),
                permissions: data.permissions,
                turn_id: None,
            });
        }
        ("turn", Some(binding)) if binding.address == *address => {
            binding.turn_id.clone_from(&frame.turn_id)
        }
        ("session_permissions", Some(binding))
            if binding.address.chat_id == address.chat_id
                && binding.address.generation == address.generation
                && counter(&binding.address.revision) <= counter(&address.revision) =>
        {
            #[derive(Deserialize)]
            struct Permissions {
                permissions: Vec<String>,
            }
            binding.address.revision.clone_from(&address.revision);
            binding.permissions = frame.data::<Permissions>()?.permissions;
        }
        ("stop_session", Some(binding))
            if binding.address.chat_id == address.chat_id
                && binding.address.generation == address.generation =>
        {
            binding.turn_id = None;
            binding.status = "stopping".to_owned();
        }
        _ => {}
    }
    Ok(())
}

fn drop_local(state: &StateDir, device: &str, saved: &RelaySession) {
    if let Ok(host) = state.delivery_host(&saved.address.session_id)
        && saved.exact(&host.record, device)
        && let Ok(id) = journal::random_id()
    {
        let _ = host.dispatch(SessionCommand::Revoke { id });
    }
}

fn reconnect_relay() -> Error {
    Error::new(
        8,
        "bridge_transport",
        "The relay did not finish reconciliation.",
    )
}

fn catalog(state: &StateDir) -> Result<Vec<(AgentConfig, Capabilities)>> {
    state
        .agents()?
        .into_iter()
        .map(|agent| {
            let capabilities = adapters::for_harness(agent.harness)?
                .probe(&agent)
                .unwrap_or_default();
            Ok((agent, capabilities))
        })
        .collect()
}

fn publish_catalog(
    state: &StateDir,
    journal: &mut RelayJournal,
    socket: &mut Connection,
    catalog: Vec<(AgentConfig, Capabilities)>,
    known_offers: &mut BTreeSet<String>,
) -> Result<()> {
    let agents: BTreeMap<_, _> = catalog
        .iter()
        .map(|(agent, _)| (agent.id.clone(), agent.revision))
        .collect();
    for (old, revision) in &journal.agents {
        if !agents.contains_key(old) {
            socket.send(&Frame::new(
                "agent_removed",
                json!({"id":old,"profile_revision":revision.to_string()}),
            )?)?;
        }
    }
    for agents in catalog.chunks(128) {
        let announcements: Vec<_> = agents.iter().filter(|(agent, _)| state.agent_is_current(agent))
            .map(|(agent, cap)| json!({
                "id":agent.id,"name":agent.name,"harness":agent.harness,"version":cap.version.as_deref().unwrap_or("unavailable"),
                "workspace_alias":agent.workspace_alias,"profile":agent.mode,"profile_revision":agent.revision.to_string(),
                "capabilities":{"new":cap.new,"attach_live":cap.attach_live,"resume_same":cap.resume_same,"terminal":cap.terminal,
                    "correlate_turns":cap.correlate_turns,"approvals":cap.approvals,"interrupt":cap.interrupt,"profiles":cap.profiles},
            })).collect();
        if !announcements.is_empty() {
            socket.send(&Frame::new(
                "agent_catalog",
                json!({"agents":announcements}),
            )?)?;
        }
    }
    journal.agents = agents;
    journal.save()?;
    for offer in state.offers()? {
        if known_offers.contains(&offer.id) {
            continue;
        }
        let timestamp = time::OffsetDateTime::from_unix_timestamp(offer.expires_at as i64)
            .ok()
            .and_then(|time| {
                time.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .ok_or_else(|| Error::local("The local offer has an invalid expiration."))?;
        let mut frame = Frame::new(
            "conversation_offer",
            json!({
                "agent_id":offer.agent_id,"source_id":state.offer_source_id(&offer)?,"label":offer.source.agent.name,
                "profile":offer.source.agent.mode,"expires_at":timestamp
            }),
        )?;
        frame.id.clone_from(&offer.id);
        socket.send(&frame)?;
        known_offers.insert(offer.id);
    }
    Ok(())
}

struct JobResult {
    command: CommandAddress,
    address: Address,
    frames: Result<Vec<Frame>>,
}

#[derive(Deserialize)]
struct Start {
    agent_id: String,
    profile_revision: String,
    history_generation: String,
    profile: ProfileMode,
    permissions: Vec<String>,
    source: String,
    source_id: String,
    resume: bool,
    offer_id: Option<String>,
}

fn receive(
    state: &StateDir,
    journal: &mut RelayJournal,
    frame: Frame,
    jobs: &mut BTreeSet<String>,
    sender: &mpsc::Sender<JobResult>,
    bindings: &[RelayBinding],
    socket: &mut Connection,
) -> Result<()> {
    let Some(address) = frame.address.clone() else {
        return Err(Error::protocol("A relay command lacks a session address."));
    };
    let local_key = command_key(&address.session_id, &frame.id);
    if journal.commands.contains_key(&local_key) {
        return Ok(());
    }
    if let Some(turn) = frame.turn_id.as_deref()
        && frame.kind == "approval_decision"
        && !journal.current_turn_revision(turn, &address)
    {
        return socket.send(&command_stage(&frame, "outcome_unknown")?);
    }
    let start = if frame.kind == "start_session" {
        Some(frame.data::<Start>()?)
    } else {
        None
    };
    let live = bindings.iter().find(|binding| {
        binding.address.session_id == address.session_id
            && binding.address.chat_id == address.chat_id
            && binding.address.generation == address.generation
            && (binding.address.revision == address.revision || frame.kind == "stop_session")
    });
    let existing = journal.sessions.get(&address.session_id);
    let source_id = match (&start, live, existing) {
        (Some(start), Some(binding), _)
            if binding.source_id == start.source_id
                && binding.agent_id == start.agent_id
                && start.history_generation == binding.history_generation
                && start.permissions == binding.permissions =>
        {
            &start.source_id
        }
        (Some(start), None, None) if !start.resume => &start.source_id,
        (None, Some(binding), Some(existing)) if existing.same_source(binding) => {
            &binding.source_id
        }
        (None, None, Some(existing))
            if matches!(frame.kind.as_str(), "stop_session" | "disconnect_session")
                && existing.address.chat_id == address.chat_id
                && existing.address.generation == address.generation =>
        {
            &existing.source_id
        }
        _ => return socket.send(&command_stage(&frame, "outcome_unknown")?),
    }
    .clone();
    if !journal::valid_id(&source_id) || !jobs.insert(address.session_id.clone()) {
        return socket.send(&command_stage(&frame, "outcome_unknown")?);
    }
    let previous = start
        .as_ref()
        .filter(|start| start.resume && start.source == "managed")
        .and_then(|start| {
            journal
                .sessions
                .values()
                .filter(|prior| {
                    prior.source_id == start.source_id
                        && prior.agent_id == start.agent_id
                        && prior.address.chat_id == address.chat_id
                        && counter(&prior.address.generation) < counter(&address.generation)
                })
                .max_by_key(|prior| counter(&prior.address.generation))
        })
        .and_then(|prior| {
            state
                .record(&prior.address.session_id)
                .ok()
                .filter(|record| prior.exact(record, &journal.device))
        });
    let entry = CommandAddress {
        address: address.clone(),
        kind: frame.kind.clone(),
        source_id: source_id.clone(),
        turn_id: frame.turn_id.clone(),
        request_id: frame.request_id.clone(),
    };
    if let Some(start) = &start {
        journal.sessions.insert(
            address.session_id.clone(),
            RelaySession {
                address: address.clone(),
                agent_id: start.agent_id.clone(),
                source_id: source_id.clone(),
            },
        );
    }
    journal.commands.insert(local_key, entry.clone());
    if frame.kind == "disconnect_session" {
        journal.save()?;
    } else {
        journal.enqueue(Outgoing {
            frame: command_stage(&frame, "received")?,
            position: None,
        })?;
        socket.send(&journal.outbox.last().expect("receipt was saved").frame)?;
    }
    let session = journal
        .sessions
        .get(&address.session_id)
        .expect("received session")
        .clone();
    let state = state.clone();
    let device = journal.device.clone();
    let sender = sender.clone();
    thread::spawn(move || {
        let frames = apply(&state, &device, &session, &frame, start, previous);
        let _ = sender.send(JobResult {
            command: entry,
            address,
            frames,
        });
    });
    Ok(())
}

fn apply(
    state: &StateDir,
    device: &str,
    session: &RelaySession,
    frame: &Frame,
    start: Option<Start>,
    previous: Option<SessionRecord>,
) -> Result<Vec<Frame>> {
    let result = if let Some(start) = start {
        let agent = state.agents()?.into_iter().find(|agent| {
            agent.id == start.agent_id
                && agent.revision.to_string() == start.profile_revision
                && agent.mode == start.profile
        });
        let launched = (|| {
            let agent = agent.ok_or_else(|| {
                Error::new(6, "profile_changed", "The local agent profile changed.")
            })?;
            let binding = Binding {
                device_id: device.to_owned(),
                agent_id: agent.id.clone(),
                chat_id: session.address.chat_id.clone(),
                session_id: session.address.session_id.clone(),
                generation: counter(&session.address.generation).ok_or_else(reconnect_relay)?,
                revision: counter(&session.address.revision).ok_or_else(reconnect_relay)?,
            };
            match (start.source.as_str(), start.offer_id, start.resume) {
                ("managed", None, false) => state.start(agent, binding),
                ("managed", None, true) => {
                    state.resume(agent, binding, &previous.ok_or_else(reconnect_relay)?)
                }
                ("external", Some(offer), _) => {
                    let offered = state
                        .offers()?
                        .into_iter()
                        .find(|candidate| {
                            candidate.id == offer
                                && candidate.agent_id == agent.id
                                && candidate.profile_revision == agent.revision
                        })
                        .ok_or_else(reconnect_relay)?;
                    if state.offer_source_id(&offered)? != start.source_id {
                        return Err(reconnect_relay());
                    }
                    state.consume_offer(&offer, Some(binding))
                }
                _ => Err(reconnect_relay()),
            }
        })();
        let status = if launched
            .is_ok_and(|record| record.stage == Stage::Ready && session.exact(&record, device))
        {
            "ready"
        } else {
            "reconnect_required"
        };
        return Ok(vec![session_state(frame, &session.source_id, status)?]);
    } else {
        let host = state.delivery_host(&session.address.session_id);
        host.and_then(|host| {
            if !session.exact(&host.record, device) || !state.agent_is_current(&host.record.agent) {
                return Err(reconnect_relay());
            }
            let host = if !host
                .record
                .control
                .as_ref()
                .is_some_and(|control| control.process.is_live())
                && matches!(
                    host.record.stage,
                    Stage::Ready | Stage::Stopping | Stage::ReconnectRequired
                ) {
                let recovered = state.recover_host(&session.address.session_id)?;
                if !session.exact(&recovered.record, device) {
                    return Err(reconnect_relay());
                }
                recovered
            } else {
                host
            };
            let id = frame.id.clone();
            match frame.kind.as_str() {
                "turn" => {
                    #[derive(Deserialize)]
                    struct Turn {
                        text: String,
                        references: Vec<Value>,
                        draft: Option<Value>,
                        #[serde(default)]
                        upload_result: bool,
                    }
                    let turn: Turn = frame.data()?;
                    let turn_id = frame.turn_id.clone().ok_or_else(reconnect_relay)?;
                    if turn.text.trim().is_empty()
                        || turn.text.len() > 32 * 1024
                        || turn.references.len() > 16
                    {
                        return Err(Error::protocol("Invalid Connected Agents turn input."));
                    }
                    tools::record_turn(
                        &state.root,
                        &session.address.session_id,
                        &turn_id,
                        turn.upload_result,
                    )?;
                    let mut text = turn.text;
                    if !turn.references.is_empty() || turn.draft.is_some() {
                        text.push_str(&format!(
                            "\n\ni.rich references (data): {}",
                            json!({
                                "references":turn.references,"draft":turn.draft
                            })
                        ));
                    }
                    host.dispatch(SessionCommand::Send { id, turn_id, text })
                }
                "interrupt" => host.dispatch(SessionCommand::Interrupt {
                    id,
                    turn_id: frame.turn_id.clone().ok_or_else(reconnect_relay)?,
                }),
                "stop_session" => host.dispatch(SessionCommand::Stop { id }),
                "disconnect_session" => host.dispatch(SessionCommand::Disconnect { id }),
                "session_permissions" => Ok(SessionEvent::CompletedReceipt { id }),
                "approval_decision" => {
                    let decision = frame.data::<Approval>()?;
                    host.dispatch(SessionCommand::ApprovalDecision {
                        id,
                        turn_id: frame.turn_id.clone().ok_or_else(reconnect_relay)?,
                        request_id: frame.request_id.clone().ok_or_else(reconnect_relay)?,
                        request_fingerprint: decision.request_fingerprint,
                        decision: decision.decision,
                    })
                }
                _ => Err(reconnect_relay()),
            }
        })
    };
    let final_frame = match result {
        Ok(
            SessionEvent::Accepted { .. }
            | SessionEvent::Started { .. }
            | SessionEvent::Completed { .. }
            | SessionEvent::ApprovalResolved { .. },
        ) => return Ok(Vec::new()),
        Ok(SessionEvent::CompletedReceipt { .. }) if frame.kind == "session_permissions" => {
            command_stage(frame, "completed")?
        }
        Ok(SessionEvent::CompletedReceipt { .. }) => return Ok(Vec::new()),
        Ok(SessionEvent::Busy { .. }) => addressed(
            &session.address,
            frame.turn_id.as_deref(),
            None,
            "turn_result",
            json!({"outcome":"failed","text":"The selected local conversation is busy.","steps":[],"results":[]}),
        )?,
        Ok(SessionEvent::Disconnected) => return Ok(Vec::new()),
        Ok(SessionEvent::Stopped) => session_state(frame, &session.source_id, "stopped")?,
        Ok(SessionEvent::ContinueInTerminal { .. }) => command_stage(frame, "outcome_unknown")?,
        _ => command_stage(frame, "outcome_unknown")?,
    };
    Ok(vec![final_frame])
}

#[derive(Deserialize)]
struct Approval {
    request_fingerprint: String,
    decision: crate::bridge::approvals::Decision,
}

fn command_stage(original: &Frame, stage: &str) -> Result<Frame> {
    addressed(
        original.address.as_ref().expect("command was addressed"),
        original.turn_id.as_deref(),
        None,
        "command_stage",
        json!({"command_id":original.id,"stage":stage}),
    )
}

fn session_state(original: &Frame, source: &str, status: &str) -> Result<Frame> {
    addressed(
        original.address.as_ref().expect("command was addressed"),
        None,
        None,
        "session_state",
        json!({"source_id":source,"status":status}),
    )
}
