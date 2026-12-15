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
        delivery::{
            CommandAddress, Outgoing, RelayJournal, RelaySession, addressed, command_key,
            rejected_turn,
        },
        journal::{self, Binding, SessionRecord, Stage},
        pair::DeviceIdentity,
        session::{MAX_LOCAL_TURN, SessionCommand, SessionEvent},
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
            let frame = &entry.frame;
            if frame.address.as_ref() != Some(&item.address) {
                return false;
            }
            if item.kind == "turn" {
                if frame.kind == "turn_result" {
                    return item.turn_id.is_some() && frame.turn_id == item.turn_id;
                }
                // The transport receipt precedes the durable session handoff.
                if frame.kind == "command_stage" && frame.payload["stage"] == "received" {
                    return false;
                }
            }
            frame.payload["command_id"] == item.id
        });
        if item.kind == "start_session" {
            // A transport receipt alone cannot prove that a native launch exists.
            // Existing journaled workers keep their claim while completing startup.
            queued = journal.outbox.iter().any(|entry| {
                entry.frame.kind == "session_state"
                    && entry.frame.address.as_ref() == Some(&item.address)
            });
            if !queued
                && proven
                && retention
                && let Some(session) = source.as_ref()
            {
                if let Some(status) = opening_status(client.state, &journal.device, session) {
                    let frame = opening_frame(session, status)?;
                    journal.enqueue(Outgoing {
                        frame: frame.clone(),
                        position: None,
                    })?;
                    socket.send(&frame)?;
                }
                queued = true;
            }
        }
        if proven
            && retention
            && matches!(item.kind.as_str(), "interrupt" | "approval_decision")
            && !journal.outbox.iter().any(|entry| {
                entry.frame.address.as_ref() == Some(&item.address)
                    && entry.frame.payload["command_id"] == item.id
                    && entry.frame.payload["stage"] == "continue_in_terminal"
            })
            && client
                .state
                .record(&item.address.session_id)
                .is_ok_and(|record| {
                    record.command_outcomes.get(&item.id)
                        == Some(&journal::RecordedOutcome::ContinueInTerminal)
                })
        {
            let outcome = addressed(
                &item.address,
                item.turn_id.as_deref(),
                item.request_id.as_deref(),
                "command_stage",
                json!({"command_id":item.id,"stage":"continue_in_terminal"}),
            )?;
            journal.enqueue(Outgoing {
                frame: outcome.clone(),
                position: None,
            })?;
            socket.send(&outcome)?;
            queued = true;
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
            "event_receipt" => {
                accept_receipt(client.state, journal, &frame, &mut bindings)?;
            }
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
    let mut catalog_running = false;
    let mut known_offers = BTreeSet::new();
    let mut previews = BTreeMap::new();
    let (job_tx, job_rx) = mpsc::channel::<JobResult>();
    let mut jobs = BTreeSet::new();
    let mut tools = tools::BridgeTools::new(client, identity)?;
    tools.set_bindings(&bindings);
    loop {
        crate::check_interrupt()?;
        if !catalog_running && Instant::now() >= next_catalog {
            catalog_running = true;
            next_catalog = Instant::now() + Duration::from_secs(30);
            let state = client.state.clone();
            let catalog_tx = catalog_tx.clone();
            thread::spawn(move || {
                let _ = catalog_tx.send(catalog(&state));
            });
        }
        if let Ok(catalog) = catalog_rx.try_recv() {
            catalog_running = false;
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
        for session in bindings
            .iter()
            .filter(|binding| binding.status == "starting")
            .filter_map(|binding| {
                journal
                    .sessions
                    .get(&binding.address.session_id)
                    .filter(|session| {
                        session.same_source(binding) && session.address == binding.address
                    })
            })
            .cloned()
            .collect::<Vec<_>>()
        {
            if jobs.contains(&session.address.session_id)
                || journal.outbox.iter().any(|entry| {
                    entry.frame.kind == "session_state"
                        && entry.frame.address.as_ref() == Some(&session.address)
                })
            {
                continue;
            }
            if let Some(status) = opening_status(client.state, &journal.device, &session) {
                let frame = opening_frame(&session, status)?;
                journal.enqueue(Outgoing {
                    frame: frame.clone(),
                    position: None,
                })?;
                socket.send(&frame)?;
            }
        }
        for frame in journal.project_spool(client.state, &bindings)? {
            socket.send(&frame)?;
        }
        for frame in journal.project_previews(client.state, &bindings, &mut previews)? {
            socket.send(&frame)?;
        }
        tools.poll(socket, journal, &bindings)?;
        let Some(frame) = socket.read()? else {
            continue;
        };
        match frame.kind.as_str() {
            "event_receipt" => {
                if journal.outbox.iter().any(|entry| {
                    frame.payload["id"] == entry.frame.id
                        && matches!(entry.frame.kind.as_str(), "agent_catalog" | "agent_removed")
                }) {
                    next_catalog = Instant::now();
                }
                if accept_receipt(client.state, journal, &frame, &mut bindings)? {
                    tools.set_bindings(&bindings);
                }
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

fn accept_receipt(
    state: &StateDir,
    journal: &mut RelayJournal,
    receipt: &Frame,
    bindings: &mut [RelayBinding],
) -> Result<bool> {
    let change = journal
        .outbox
        .iter()
        .find(|entry| receipt.payload["id"] == entry.frame.id)
        .map(|entry| entry.frame.clone());
    journal.receipt(state, receipt)?;
    let Some(frame) = change else {
        return Ok(false);
    };
    let Some(binding) = bindings
        .iter_mut()
        .find(|binding| Some(&binding.address) == frame.address.as_ref())
    else {
        return Ok(false);
    };
    match frame.kind.as_str() {
        "turn_result" if binding.turn_id == frame.turn_id => {
            binding.turn_id = None;
            Ok(true)
        }
        "session_state" if binding.status == "starting" => {
            if let Some(status) = frame.payload["status"].as_str() {
                binding.status = status.to_owned();
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn opening_status(state: &StateDir, device: &str, session: &RelaySession) -> Option<&'static str> {
    let Ok(record) = state.record(&session.address.session_id) else {
        return Some("reconnect_required");
    };
    if !session.exact(&record, device) || !state.agent_is_current(&record.agent) {
        return Some("reconnect_required");
    }
    match record.stage {
        Stage::Starting => None,
        Stage::Ready
            if record
                .source
                .as_ref()
                .is_some_and(|source| source.process.is_live())
                && record
                    .control
                    .as_ref()
                    .is_some_and(|control| control.process.is_live()) =>
        {
            Some("ready")
        }
        _ => Some("reconnect_required"),
    }
}

fn opening_frame(session: &RelaySession, status: &str) -> Result<Frame> {
    addressed(
        &session.address,
        None,
        None,
        "session_state",
        json!({"source_id":session.source_id,"status":status}),
    )
}

fn retained_turn(state: &StateDir, item: &Pending) -> bool {
    state.record(&item.address.session_id).is_ok_and(|record| {
        record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == item.id)
            || record.command_outcomes.contains_key(&item.id)
            || record.completed_command_ids.contains(&item.id)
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
    let current: BTreeMap<_, _> = state
        .agents()?
        .into_iter()
        .map(|agent| (agent.id, agent.revision))
        .collect();
    for frame in queue_removed_agents(journal, &current)? {
        socket.send(&frame)?;
    }
    for frame in queue_catalog(journal, &current, &catalog)? {
        socket.send(&frame)?;
    }
    for offer in state.offers()? {
        if offer.device_id.as_deref() != Some(&journal.device) || known_offers.contains(&offer.id) {
            continue;
        }
        let timestamp = time::OffsetDateTime::from_unix_timestamp(offer.expires_at as i64)
            .ok()
            .and_then(|time| {
                time.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .ok_or_else(|| Error::local("The local offer has an invalid expiration."))?;
        let mut payload = json!({
            "agent_id":offer.agent_id,"source_id":state.offer_source_id(&offer)?,"label":offer.source.agent.name,
            "profile":offer.source.agent.mode,"expires_at":timestamp
        });
        if let Some(profile) = &offer.source.source.profile {
            payload["access"] = json!(profile.local_access());
        }
        if let Some(mcp) = offer.mcp_access() {
            payload["mcp"] = json!(mcp);
        }
        let mut frame = Frame::new("conversation_offer", payload)?;
        frame.id.clone_from(&offer.id);
        socket.send(&frame)?;
        known_offers.insert(offer.id);
    }
    Ok(())
}

fn queue_catalog(
    journal: &mut RelayJournal,
    current: &BTreeMap<String, u64>,
    catalog: &[(AgentConfig, Capabilities)],
) -> Result<Vec<Frame>> {
    let mut frames = Vec::new();
    for agents in catalog.chunks(128) {
        let announcements: Vec<_> = agents.iter()
            .filter(|(agent, _)| current.get(&agent.id) == Some(&agent.revision)
                && !journal.pending_agent(&agent.id)
                && journal.acknowledged_agents.get(&agent.id).is_none_or(|known| *known <= agent.revision))
            .filter_map(|(agent, cap)| {
                let mut announcement = json!({
                "id":agent.id,"name":agent.name,"harness":agent.harness,"version":cap.version.as_deref().unwrap_or("unavailable"),
                "workspace_alias":agent.workspace_alias,"profile":agent.mode,"profile_revision":agent.revision.to_string(),
                "capabilities":{"new":cap.new,"attach_live":cap.attach_live,"resume_same":cap.resume_same,"terminal":cap.terminal,
                    "correlate_turns":cap.correlate_turns,"approvals":cap.approvals,"interrupt":cap.interrupt,"profiles":cap.profiles},
                });
                if let Some(model) = &agent.model {
                    announcement["model"] = json!(adapters::display_model(model).unwrap_or_else(|| "Fixed on device".into()));
                }
                if let Some(access) = &cap.custom_access {
                    announcement["custom_access"] = json!(access);
                }
                if agent.mode == ProfileMode::Custom {
                    announcement["custom_mcp"] = json!(cap.custom_mcp.unwrap_or(adapters::McpAccess::Unknown));
                }
                (journal.acknowledged_catalog.get(&agent.id) != Some(&announcement)).then_some(announcement)
            }).collect();
        if !announcements.is_empty() {
            let frame = Frame::new("agent_catalog", json!({"agents":announcements}))?;
            journal.enqueue(Outgoing {
                frame: frame.clone(),
                position: None,
            })?;
            frames.push(frame);
        }
    }
    Ok(frames)
}

fn queue_removed_agents(
    journal: &mut RelayJournal,
    current: &BTreeMap<String, u64>,
) -> Result<Vec<Frame>> {
    let removed = journal
        .acknowledged_agents
        .iter()
        .filter(|(id, _)| !current.contains_key(*id) && !journal.pending_agent(id))
        .map(|(id, revision)| (id.clone(), *revision))
        .collect::<Vec<_>>();
    let mut frames = Vec::new();
    for (id, revision) in removed {
        let frame = Frame::new(
            "agent_removed",
            json!({"id":id,"profile_revision":revision.to_string()}),
        )?;
        journal.enqueue(Outgoing {
            frame: frame.clone(),
            position: None,
        })?;
        frames.push(frame);
    }
    Ok(frames)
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
        let outcome = command_stage(&frame, "continue_in_terminal")?;
        journal.enqueue(Outgoing {
            frame: outcome.clone(),
            position: None,
        })?;
        return socket.send(&outcome);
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
        .and_then(|start| previous_session(state, journal, start, &address, jobs));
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

fn previous_session(
    state: &StateDir,
    journal: &RelayJournal,
    start: &Start,
    address: &Address,
    jobs: &BTreeSet<String>,
) -> Option<SessionRecord> {
    if !start.resume || start.source != "managed" {
        return None;
    }
    let mut verified: Option<SessionRecord> = None;
    for prior in journal.sessions.values().filter(|prior| {
        prior.source_id == start.source_id
            && prior.agent_id == start.agent_id
            && prior.address.chat_id == address.chat_id
            && counter(&prior.address.generation) < counter(&address.generation)
    }) {
        if jobs.contains(&prior.address.session_id) {
            return None;
        }
        let record = match state.record(&prior.address.session_id) {
            Ok(record) if prior.exact(&record, &journal.device) => record,
            Err(error) if error.code() == "session_not_found" => continue,
            _ => return None,
        };
        if record.has_live_processes() {
            return None;
        }
        // The source is published only after Ready. A failed launch attempt has its
        // own binding and leaves the preceding verified source intact.
        if record.source.is_some()
            && verified
                .as_ref()
                .is_none_or(|old| old.binding.generation < record.binding.generation)
        {
            verified = Some(record);
        }
    }
    verified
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
                                && candidate.device_id.as_deref() == Some(device)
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
        if launched.is_ok_and(|record| {
            session.exact(&record, device) && matches!(record.stage, Stage::Starting | Stage::Ready)
        }) {
            // The relay loop observes this exact record even if its original
            // launch waiter (or socket) has gone away.
            return Ok(Vec::new());
        }
        return Ok(vec![session_state(
            frame,
            &session.source_id,
            "reconnect_required",
        )?]);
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
                    let mut text = turn.text;
                    if !turn.references.is_empty() || turn.draft.is_some() {
                        text.push_str(&format!(
                            "\n\ni.rich references (data): {}",
                            json!({
                                "references":turn.references,"draft":turn.draft
                            })
                        ));
                    }
                    if text.len() > MAX_LOCAL_TURN {
                        return Err(Error::new(
                            6,
                            "turn_input_rejected",
                            "The assembled turn exceeds the local limit.",
                        ));
                    }
                    tools::record_turn(
                        &state.root,
                        &session.address.session_id,
                        &turn_id,
                        turn.upload_result,
                    )?;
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
            | SessionEvent::Rejected { .. }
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
        Ok(SessionEvent::ContinueInTerminal { .. })
            if frame.kind == "interrupt" || frame.kind == "approval_decision" =>
        {
            command_stage(frame, "continue_in_terminal")?
        }
        Err(error) if error.code() == "turn_input_rejected" => rejected_turn(
            &session.address,
            frame.turn_id.as_deref().ok_or_else(reconnect_relay)?,
        )?,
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
        if stage == "continue_in_terminal" {
            original.request_id.as_deref()
        } else {
            None
        },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Profile;

    #[test]
    fn resume_reuses_the_last_verified_source_after_a_failed_launch() {
        use crate::bridge::terminal::ProcessIdentity;
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1:1", temp.path().to_owned());
        let state = StateDir::open(&profile).unwrap();
        let id = || journal::random_id().unwrap();
        let device = id();
        let agent = id();
        let chat = id();
        let source = id();
        let mut relay = RelayJournal::open(&state, &device).unwrap();
        journal::private_dir(&state.root.join("sessions")).unwrap();
        let add = |relay: &mut RelayJournal, generation: u64, source_record: Value| {
            let session = id();
            let address = Address {
                chat_id: chat.clone(),
                session_id: session.clone(),
                generation: generation.to_string(),
                revision: "1".into(),
            };
            relay.sessions.insert(
                session.clone(),
                RelaySession {
                    address,
                    agent_id: agent.clone(),
                    source_id: source.clone(),
                },
            );
            let dir = state.root.join("sessions").join(&session);
            journal::private_dir(&dir).unwrap();
            let record: SessionRecord = serde_json::from_value(json!({
                "version":journal::VERSION,"context":state.context,"binding":{
                    "device_id":device,"agent_id":agent,"chat_id":chat,"session_id":session,"generation":generation,"revision":1
                },"owner":"managed","agent":{"id":agent,"alias":"fixture","name":"Fixture","workspace":temp.path(),
                    "workspace_alias":"Fixture","mode":"custom","harness":"codex","binary":"/bin/false","revision":1
                },"stage":"reconnect_required","source":source_record,"last_confirmed_position":0,"completed_command_ids":[]
            })).unwrap();
            record.save(&dir.join("record.json")).unwrap();
            session
        };
        let verified = add(
            &mut relay,
            1,
            json!({"thread_id":"verified-thread","socket":{
            "path":"/fixture/source","locator":"/fixture/source","device":0,"inode":0
        },"process":{"pid":0,"started_at":0,"uid":0}}),
        );
        let failed = add(&mut relay, 2, Value::Null);
        let address = Address {
            chat_id: chat,
            session_id: id(),
            generation: "3".into(),
            revision: "1".into(),
        };
        let start: Start = serde_json::from_value(json!({"agent_id":agent,"history_generation":"1","profile_revision":"1",
            "profile":"custom","permissions":[],"source":"managed","source_id":source,"resume":true})).unwrap();
        let mut jobs = BTreeSet::new();
        let select =
            |jobs: &BTreeSet<String>| previous_session(&state, &relay, &start, &address, jobs);
        assert_eq!(select(&jobs).unwrap().binding.session_id, verified);
        jobs.insert(failed.clone());
        assert!(select(&jobs).is_none());
        jobs.clear();
        let mut record = state.record(&failed).unwrap();
        record.starting_worker = Some(ProcessIdentity::read(std::process::id()).unwrap());
        record
            .save(&state.root.join("sessions").join(failed).join("record.json"))
            .unwrap();
        assert!(select(&jobs).is_none());
    }

    #[test]
    fn a_removed_agent_waits_for_the_pending_catalog_receipt() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1:1", temp.path().to_owned());
        let state = StateDir::open(&profile).unwrap();
        let device = journal::random_id().unwrap();
        let agent = journal::random_id().unwrap();
        let mut journal = RelayJournal::open(&state, &device).unwrap();
        journal.acknowledged_agents.insert(agent.clone(), 1);
        let pending = Frame::new(
            "agent_catalog",
            json!({
                "agents":[{"id":agent,"profile_revision":"2"}]
            }),
        )
        .unwrap();
        journal
            .enqueue(Outgoing {
                frame: pending.clone(),
                position: None,
            })
            .unwrap();

        assert!(
            queue_removed_agents(&mut journal, &BTreeMap::new())
                .unwrap()
                .is_empty()
        );
        drop(journal);
        let mut journal = RelayJournal::open(&state, &device).unwrap();
        assert_eq!(journal.outbox[0].frame.id, pending.id);
        let receipt = Frame::new("event_receipt", json!({"id":pending.id,"replay":false})).unwrap();
        journal.receipt(&state, &receipt).unwrap();
        let removal = queue_removed_agents(&mut journal, &BTreeMap::new())
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(removal.payload["profile_revision"], "2");
    }

    #[test]
    fn a_superseding_profile_waits_for_the_frozen_catalog_and_skips_stale_scans() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1:1", temp.path().to_owned());
        let state = StateDir::open(&profile).unwrap();
        let device = journal::random_id().unwrap();
        let id = journal::random_id().unwrap();
        let mut store = RelayJournal::open(&state, &device).unwrap();
        store.acknowledged_agents.insert(id.clone(), 1);
        let config = |revision| {
            serde_json::from_value::<AgentConfig>(json!({
                "id":id,"alias":"fixture","name":"Fixture","workspace":temp.path(),
                "workspace_alias":"Fixture","mode":"custom","harness":"codex","binary":"/bin/false",
                "revision":revision
            }))
            .unwrap()
        };
        let snapshot = |revision| [(config(revision), Capabilities::default())];
        let current = |revision| BTreeMap::from([(id.clone(), revision)]);

        assert!(
            queue_catalog(&mut store, &current(3), &snapshot(2))
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.acknowledged_agents[&id], 1);
        let pending = queue_catalog(&mut store, &current(2), &snapshot(2))
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(store.acknowledged_agents[&id], 1);
        assert!(
            queue_catalog(&mut store, &current(3), &snapshot(3))
                .unwrap()
                .is_empty()
        );

        let receipt = Frame::new("event_receipt", json!({"id":pending.id,"replay":false})).unwrap();
        store.receipt(&state, &receipt).unwrap();
        assert_eq!(store.acknowledged_agents[&id], 2);
        assert!(
            queue_catalog(&mut store, &current(3), &snapshot(2))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            queue_catalog(&mut store, &current(3), &snapshot(3)).unwrap()[0].payload["agents"][0]["profile_revision"],
            "3"
        );
    }

    #[test]
    fn catalog_republishes_availability_changes_at_the_same_profile_revision() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1:1", temp.path().to_owned());
        let state = StateDir::open(&profile).unwrap();
        let mut store = RelayJournal::open(&state, &journal::random_id().unwrap()).unwrap();
        let id = journal::random_id().unwrap();
        let agent: AgentConfig = serde_json::from_value(json!({
            "id":id,"alias":"fixture","name":"Fixture","workspace":temp.path(),
            "workspace_alias":"Fixture","mode":"custom","harness":"codex","binary":"/bin/false","revision":1
        })).unwrap();
        let current = BTreeMap::from([(id.clone(), 1)]);
        let offline = [(agent.clone(), Capabilities::default())];
        let online = [(
            agent,
            Capabilities {
                new: true,
                terminal: true,
                profiles: vec![ProfileMode::Custom],
                ..Default::default()
            },
        )];
        let publish = |store: &mut RelayJournal, snapshot: &[(AgentConfig, Capabilities)]| {
            queue_catalog(store, &current, snapshot).unwrap()
        };
        let receipt = |store: &mut RelayJournal, frame: Frame| {
            let ack = Frame::new("event_receipt", json!({"id":frame.id,"replay":false})).unwrap();
            store.receipt(&state, &ack).unwrap();
        };
        let first = publish(&mut store, &offline).pop().unwrap();
        assert!(publish(&mut store, &online).is_empty());
        receipt(&mut store, first);
        let recovered = publish(&mut store, &online)
            .pop()
            .expect("Recovered availability must be announced");
        assert_eq!(recovered.payload["agents"][0]["profile_revision"], "1");
        assert_eq!(recovered.payload["agents"][0]["capabilities"]["new"], true);
        receipt(&mut store, recovered);
        assert!(publish(&mut store, &online).is_empty());
        assert!(!publish(&mut store, &offline).is_empty());
    }

    #[test]
    fn agent_removal_keeps_its_identity_until_relay_receipt() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1:1", temp.path().to_owned());
        let state = StateDir::open(&profile).unwrap();
        let device = journal::random_id().unwrap();
        let retired = journal::random_id().unwrap();
        let mut journal = RelayJournal::open(&state, &device).unwrap();
        journal.acknowledged_agents.insert(retired.clone(), 3);
        let frames = queue_removed_agents(&mut journal, &BTreeMap::new()).unwrap();
        let frame = &frames[0];
        assert_eq!(frame.payload, json!({"id":retired,"profile_revision":"3"}));
        drop(journal);

        let mut journal = RelayJournal::open(&state, &device).unwrap();
        assert_eq!(journal.outbox[0].frame.id, frame.id);
        assert!(
            queue_removed_agents(&mut journal, &BTreeMap::new())
                .unwrap()
                .is_empty()
        );
        let receipt = Frame::new("event_receipt", json!({"id":frame.id,"replay":false})).unwrap();
        journal.receipt(&state, &receipt).unwrap();
        assert!(!journal.acknowledged_agents.contains_key(&retired));
        assert!(journal.outbox.is_empty());
    }

    #[test]
    fn terminal_only_decision_echoes_the_native_request_address() {
        let examples: Value =
            serde_json::from_str(include_str!("../../../contracts/connected/examples.json"))
                .unwrap();
        let mut command: Frame =
            serde_json::from_value(examples["approval_requested"].clone()).unwrap();
        command.kind = "approval_decision".to_owned();
        let frame = command_stage(&command, "continue_in_terminal").unwrap();
        assert_eq!(frame.turn_id, command.turn_id);
        assert_eq!(frame.request_id, command.request_id);
        assert_eq!(frame.address, command.address);
        assert_eq!(
            frame.payload,
            json!({"command_id":command.id,"stage":"continue_in_terminal"})
        );
    }
}
