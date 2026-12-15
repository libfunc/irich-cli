use std::{collections::VecDeque, path::Path};

use serde::{Deserialize, Serialize};

use super::{
    journal::{RecordedOutcome, SessionRecord},
    session::SessionEvent,
};
use crate::api::{Error, Result};

const MAX_BUFFERED_EVENTS: usize = 16;
const PAUSE_AT: usize = MAX_BUFFERED_EVENTS - 4;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024 - 128;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Delivery {
    pub position: u64,
    pub event: SessionEvent,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Deliveries {
    pending: VecDeque<Delivery>,
}

impl Deliveries {
    fn push(&mut self, position: u64, event: SessionEvent) -> Result<()> {
        let limit = if matches!(event, SessionEvent::Stopped) {
            MAX_BUFFERED_EVENTS
        } else {
            MAX_BUFFERED_EVENTS - 1
        };
        if self.pending.len() >= limit {
            return Err(Error::local("The local delivery queue is full."));
        }
        let entry = Delivery { position, event };
        if serde_json::to_vec(&entry)
            .map_err(|_| Error::protocol("Could not encode a local event."))?
            .len()
            + 1
            > MAX_BATCH_BYTES
        {
            return Err(Error::protocol("A local event exceeds its delivery limit."));
        }
        self.pending.push_back(entry);
        Ok(())
    }

    pub fn should_pause(&self) -> bool {
        self.pending.len() >= PAUSE_AT
    }

    pub fn has_room_before_stop_receipt(&self) -> bool {
        self.pending.len() < MAX_BUFFERED_EVENTS - 1
    }

    pub fn has_pause_notice(&self) -> bool {
        self.pending
            .iter()
            .any(|delivery| matches!(delivery.event, SessionEvent::DeliveryPaused))
    }

    pub fn has_unacknowledged_outcome_unknown(&self) -> bool {
        self.pending
            .iter()
            .any(|delivery| matches!(delivery.event, SessionEvent::OutcomeUnknown { .. }))
    }

    pub(crate) fn batch(&self) -> Result<Vec<Delivery>> {
        let mut bytes = 0;
        let mut batch = Vec::new();
        for delivery in &self.pending {
            let size = serde_json::to_vec(delivery)
                .map_err(|_| Error::protocol("Could not encode a local event."))?
                .len()
                + 1;
            if bytes + size > MAX_BATCH_BYTES {
                if batch.is_empty() {
                    return Err(Error::protocol("A local event exceeds its delivery limit."));
                }
                break;
            }
            bytes += size;
            batch.push(delivery.clone());
        }
        Ok(batch)
    }

    pub fn until(&self, position: u64) -> impl Iterator<Item = &SessionEvent> {
        self.pending
            .iter()
            .take_while(move |delivery| delivery.position <= position)
            .map(|delivery| &delivery.event)
    }

    fn discard_through(&mut self, position: u64) {
        while self
            .pending
            .front()
            .is_some_and(|delivery| delivery.position <= position)
        {
            self.pending.pop_front();
        }
    }

    pub fn outcome(&self, id: &str) -> Option<SessionEvent> {
        self.pending
            .iter()
            .rev()
            .find(|entry| match &entry.event {
                SessionEvent::Started { id: request, .. }
                | SessionEvent::Completed { id: request, .. }
                | SessionEvent::Busy { id: request }
                | SessionEvent::Rejected { id: request }
                | SessionEvent::OutcomeUnknown { id: request } => request == id,
                _ => false,
            })
            .map(|delivery| delivery.event.clone())
    }
}

impl SessionRecord {
    pub fn offer_deliveries(&mut self, path: &Path) -> Result<Vec<Delivery>> {
        let batch = self.deliveries.batch()?;
        if let Some(last) = batch.last()
            && last.position > self.last_offered_position
        {
            self.last_offered_position = last.position;
            self.save(path)?;
        }
        Ok(batch)
    }

    pub fn enqueue(&mut self, path: &Path, event: SessionEvent) -> Result<()> {
        let position = self
            .last_emitted_position
            .max(self.last_confirmed_position)
            .checked_add(1)
            .ok_or_else(|| Error::local("The local delivery sequence is exhausted."))?;
        self.deliveries.push(position, event)?;
        self.last_emitted_position = position;
        // The decision, turn stage, position and its event are committed together.
        self.save(path)
    }

    pub fn acknowledge(&mut self, path: &Path, position: u64) -> Result<()> {
        if position <= self.last_confirmed_position {
            return Ok(());
        }
        if position > self.last_offered_position {
            return Err(Error::protocol(
                "The local delivery position was not offered.",
            ));
        }
        let mut next = self.clone();
        for event in self.deliveries.until(position) {
            let (id, outcome) = match event {
                SessionEvent::Completed { id, .. } | SessionEvent::Rejected { id } => {
                    (id, RecordedOutcome::Completed)
                }
                SessionEvent::Busy { id } => (id, RecordedOutcome::Busy),
                _ => continue,
            };
            next.command_outcomes.insert(id.clone(), outcome);
            if next
                .pending
                .as_ref()
                .is_some_and(|pending| &pending.id == id)
            {
                next.pending = None;
            }
        }
        next.last_confirmed_position = position;
        next.deliveries.discard_through(position);
        next.save(path)?;
        *self = next;
        Ok(())
    }
}

use super::{
    adapters::LocalCommandStatus,
    client::{Address, Frame, Pending, RelayBinding},
    config::StateDir,
    journal::{self, CommandStage, Stage},
    session::SessionCommand,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Serialize, Deserialize)]
pub(super) struct RelayJournal {
    #[serde(skip)]
    pub(super) path: std::path::PathBuf,
    #[serde(skip)]
    pub(super) intact: bool,
    pub(super) device: String,
    pub(super) sessions: BTreeMap<String, RelaySession>,
    pub(super) commands: BTreeMap<String, CommandAddress>,
    pub(super) outbox: Vec<Outgoing>,
    #[serde(default)]
    pub(super) acknowledged_agents: BTreeMap<String, u64>,
    #[serde(default)]
    pub(super) acknowledged_catalog: BTreeMap<String, Value>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RelaySession {
    pub(super) address: Address,
    pub(super) agent_id: String,
    pub(super) source_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CommandAddress {
    #[serde(flatten)]
    pub(super) address: Address,
    pub(super) kind: String,
    pub(super) source_id: String,
    pub(super) turn_id: Option<String>,
    pub(super) request_id: Option<String>,
}

impl CommandAddress {
    pub(super) fn matches(&self, pending: &Pending) -> bool {
        self.address == pending.address
            && self.kind == pending.kind
            && self.source_id == pending.source_id
            && self.turn_id == pending.turn_id
            && self.request_id == pending.request_id
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Outgoing {
    pub(super) frame: Frame,
    pub(super) position: Option<u64>,
}

impl RelayJournal {
    pub fn open(state: &StateDir, device: &str) -> Result<Self> {
        let path = state.root.join("relay.json");
        let old: Option<Self> = journal::read_optional(&path)?;
        if let Some(mut old) = old
            && old.device == device
        {
            old.path = path;
            old.intact = true;
            return Ok(old);
        }
        Ok(Self {
            path,
            intact: false,
            device: device.to_owned(),
            sessions: BTreeMap::new(),
            commands: BTreeMap::new(),
            outbox: Vec::new(),
            acknowledged_agents: BTreeMap::new(),
            acknowledged_catalog: BTreeMap::new(),
        })
    }

    pub(super) fn save(&self) -> Result<()> {
        journal::save(&self.path, self)
    }

    pub fn initialize(state: &StateDir, device: &str) -> Result<()> {
        Self::open(state, device)?.save()
    }

    pub(super) fn current_turn_revision(&self, turn: &str, address: &Address) -> bool {
        self.commands
            .get(&command_key(&address.session_id, turn))
            .is_some_and(|command| command.kind == "turn" && command.address == *address)
    }

    pub(super) fn scoped_record(
        &self,
        state: &StateDir,
        binding: &RelayBinding,
    ) -> Option<SessionRecord> {
        let saved = self.sessions.get(&binding.address.session_id)?;
        let record = state.record(&binding.address.session_id).ok()?;
        (saved.same_source(binding) && saved.exact(&record, &self.device)).then_some(record)
    }

    pub fn revoke(&self, state: &StateDir, device: &str) {
        for session in self.sessions.values() {
            if let Ok(host) = state.delivery_host(&session.address.session_id)
                && session.exact(&host.record, device)
                && let Ok(id) = journal::random_id()
            {
                let _ = host.dispatch(SessionCommand::Revoke { id });
            }
        }
    }

    pub(super) fn enqueue(&mut self, output: Outgoing) -> Result<()> {
        self.outbox.push(output);
        self.save()
    }

    pub(super) fn receipt(&mut self, state: &StateDir, frame: &Frame) -> Result<()> {
        if frame.address.is_some() || frame.turn_id.is_some() || frame.request_id.is_some() {
            return Err(Error::protocol("The relay receipt has an invalid address."));
        }
        let id = frame.payload["id"]
            .as_str()
            .ok_or_else(|| Error::protocol("Invalid event receipt."))?;
        let Some(index) = self.outbox.iter().position(|entry| entry.frame.id == id) else {
            return Ok(());
        };
        let entry = &self.outbox[index];
        if let Some(position) = entry.position {
            let address = entry
                .frame
                .address
                .as_ref()
                .expect("position requires a session");
            let session = self
                .sessions
                .get(&address.session_id)
                .ok_or_else(|| Error::local("The delivery session was lost."))?;
            let mut host = state.delivery_host(&address.session_id)?;
            if !session.exact(&host.record, &self.device) {
                return Err(Error::protocol("The acknowledged local session changed."));
            }
            host.acknowledge(position)?;
        }
        self.retire(index, true)
    }

    fn retire(&mut self, index: usize, acknowledged: bool) -> Result<()> {
        let retired = self.outbox.remove(index);
        match retired.frame.kind.as_str() {
            "agent_catalog" if acknowledged => {
                for (id, revision, announcement) in catalog_agents(&retired.frame) {
                    let known = self.acknowledged_agents.entry(id.to_owned()).or_default();
                    if revision >= *known {
                        *known = revision;
                        self.acknowledged_catalog
                            .insert(id.to_owned(), announcement.clone());
                    }
                }
            }
            "agent_removed"
                if let Some(agent) = retired.frame.payload["id"].as_str()
                    && self.acknowledged_agents.get(agent).is_some_and(|revision| {
                        retired.frame.payload["profile_revision"]
                            .as_str()
                            .and_then(super::client::counter)
                            == Some(*revision)
                    }) =>
            {
                self.acknowledged_agents.remove(agent);
                self.acknowledged_catalog.remove(agent);
            }
            _ => {}
        }
        self.save()
    }

    pub(super) fn pending_agent(&self, id: &str) -> bool {
        self.outbox
            .iter()
            .any(|entry| match entry.frame.kind.as_str() {
                "agent_catalog" => catalog_agents(&entry.frame).any(|(agent, _, _)| agent == id),
                "agent_removed" => entry.frame.payload["id"] == id,
                _ => false,
            })
    }

    pub(super) fn reject(&mut self, state: &StateDir, frame: &Frame) -> Result<()> {
        let Some(index) = self
            .outbox
            .iter()
            .position(|entry| entry.frame.id == frame.id)
        else {
            return Ok(());
        };
        let entry = &self.outbox[index];
        // An explicit terminal rejection retires this projection. Never retry
        // the native effect or emit the same old data under a newer grant.
        if let Some(position) = entry.position
            && let Some(address) = entry.frame.address.as_ref()
            && let Some(session) = self.sessions.get(&address.session_id)
            && let Ok(mut host) = state.delivery_host(&address.session_id)
            && session.exact(&host.record, &self.device)
        {
            host.acknowledge(position)?;
        }
        self.retire(index, false)
    }

    pub(super) fn project_previews(
        &self,
        state: &StateDir,
        bindings: &[RelayBinding],
        sent: &mut BTreeMap<String, (String, u64)>,
    ) -> Result<Vec<Frame>> {
        sent.retain(|session, (turn, _)| {
            bindings.iter().any(|binding| {
                binding.address.session_id == *session && binding.turn_id.as_deref() == Some(turn)
            })
        });
        let mut frames = Vec::new();
        for binding in bindings {
            let Some(turn) = binding.turn_id.as_deref() else {
                continue;
            };
            if !self.current_turn_revision(turn, &binding.address) {
                continue;
            }
            let Some(record) = self.scoped_record(state, binding) else {
                continue;
            };
            if record.stage != Stage::Ready
                || record.binding.revision.to_string() != binding.address.revision
                || !record.pending.as_ref().is_some_and(|pending| {
                    pending.turn_id == turn && pending.stage == CommandStage::Accepted
                })
                || !record
                    .control
                    .as_ref()
                    .is_some_and(|control| control.process.is_live())
            {
                continue;
            }
            let Some(preview) = record.preview.filter(|preview| preview.turn_id == turn) else {
                continue;
            };
            let session = &binding.address.session_id;
            if sent.get(session).is_some_and(|(last_turn, last_index)| {
                last_turn == turn && *last_index >= preview.index
            }) {
                continue;
            }
            frames.push(addressed(
                &binding.address,
                Some(turn),
                None,
                "turn_fragment",
                json!({
                    "index":preview.index.to_string(),"text":preview.text,"replace":true,
                    "steps":project_steps(preview.local_command)
                }),
            )?);
            sent.insert(session.clone(), (turn.to_owned(), preview.index));
        }
        Ok(frames)
    }

    pub(super) fn project_spool(
        &mut self,
        state: &StateDir,
        bindings: &[RelayBinding],
    ) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        for session in self.sessions.values().cloned().collect::<Vec<_>>() {
            let candidates = |entry: &Outgoing| {
                entry
                    .frame
                    .address
                    .as_ref()
                    .is_some_and(|address| address.session_id == session.address.session_id)
            };
            if self.outbox.iter().any(candidates) {
                continue;
            }
            let Some(current) = bindings.iter().find(|binding| session.same_source(binding)) else {
                continue;
            };
            let Ok(mut host) = state.delivery_host(&session.address.session_id) else {
                continue;
            };
            if !session.exact(&host.record, &self.device) {
                continue;
            }
            for Delivery { position, event } in
                host.poll_deliveries(Duration::ZERO).unwrap_or_default()
            {
                if let Some(frame) = project(&self.commands, current, &event, &state.root)? {
                    self.enqueue(Outgoing {
                        frame: frame.clone(),
                        position: Some(position),
                    })?;
                    frames.push(frame);
                    break;
                }
                host.acknowledge(position)?;
            }
        }
        Ok(frames)
    }
}

impl RelaySession {
    pub(super) fn exact(&self, record: &SessionRecord, device: &str) -> bool {
        record.binding.device_id == device
            && record.binding.agent_id == self.agent_id
            && record.binding.session_id == self.address.session_id
            && record.binding.chat_id == self.address.chat_id
            && record.binding.generation.to_string() == self.address.generation
    }

    pub(super) fn same_source(&self, current: &RelayBinding) -> bool {
        self.address.session_id == current.address.session_id
            && self.address.chat_id == current.address.chat_id
            && self.address.generation == current.address.generation
            && self.agent_id == current.agent_id
            && self.source_id == current.source_id
    }
}

fn catalog_agents(frame: &Frame) -> impl Iterator<Item = (&str, u64, &Value)> {
    frame.payload["agents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|agent| {
            Some((
                agent["id"].as_str()?,
                super::client::counter(agent["profile_revision"].as_str()?)?,
                agent,
            ))
        })
}

pub(super) fn command_key(session: &str, command: &str) -> String {
    format!("{session}.{command}")
}

pub(super) fn addressed(
    address: &Address,
    turn: Option<&str>,
    request: Option<&str>,
    kind: &str,
    payload: Value,
) -> Result<Frame> {
    let mut frame = Frame::new(kind, payload)?;
    frame.address = Some(address.clone());
    frame.turn_id = turn.map(str::to_owned);
    frame.request_id = request.map(str::to_owned);
    Ok(frame)
}

pub(super) fn rejected_turn(address: &Address, turn: &str) -> Result<Frame> {
    addressed(
        address,
        Some(turn),
        None,
        "turn_result",
        json!({
            "outcome":"failed","text":"The selected local conversation could not accept the turn input.",
            "steps":[],"results":[]
        }),
    )
}

fn project_steps(local_command: Option<LocalCommandStatus>) -> Vec<Value> {
    local_command
        .into_iter()
        .map(|status| json!({"label":"Local command", "status":status}))
        .collect()
}

fn project(
    commands: &BTreeMap<String, CommandAddress>,
    current: &RelayBinding,
    event: &SessionEvent,
    root: &Path,
) -> Result<Option<Frame>> {
    let stage = |id: &str, status: &str| -> Result<Option<Frame>> {
        commands
            .get(&command_key(&current.address.session_id, id))
            .map(|saved| {
                addressed(
                    &saved.address,
                    saved.turn_id.as_deref(),
                    None,
                    "command_stage",
                    json!({"command_id":id,"stage":status}),
                )
            })
            .transpose()
    };
    let status = |status: &str| {
        addressed(
            &current.address,
            None,
            None,
            "session_state",
            json!({"source_id":current.source_id,"status":status}),
        )
        .map(Some)
    };
    let turn_result = |id: &str, turn: Option<&str>, outcome: Value, text: &str, local_command| {
        commands
            .get(&command_key(&current.address.session_id, id))
            .map(|saved| {
                let turn = turn.or(saved.turn_id.as_deref());
                let results = turn
                    .map(|turn| super::tools::result_links(root, &saved.address, turn))
                    .transpose()?
                    .unwrap_or_default();
                addressed(
                    &saved.address,
                    turn,
                    None,
                    "turn_result",
                    json!({"outcome":outcome,"text":text,"steps":project_steps(local_command),"results":results}),
                )
            })
            .transpose()
    };
    match event {
        SessionEvent::Accepted { .. } => Ok(None),
        SessionEvent::Started { id, .. } => stage(id, "started"),
        SessionEvent::Completed {
            id,
            turn_id,
            text,
            status,
            local_command,
            ..
        } => turn_result(id, Some(turn_id), json!(status), text, *local_command),
        SessionEvent::Busy { id } => turn_result(
            id,
            None,
            json!("failed"),
            "The selected local conversation is busy.",
            None,
        ),
        SessionEvent::Rejected { id } => {
            let Some(saved) = commands.get(&command_key(&current.address.session_id, id)) else {
                return Ok(None);
            };
            let Some(turn) = saved.turn_id.as_deref() else {
                return Ok(None);
            };
            super::tools::clear_turn_intent(root, &saved.address.session_id, turn)?;
            rejected_turn(&saved.address, turn).map(Some)
        }
        SessionEvent::OutcomeUnknown { id } => {
            turn_result(id, None, json!("outcome_unknown"), "", None)
        }
        SessionEvent::ApprovalRequested { turn_id, prompt } => {
            if current.turn_id.as_deref() != Some(turn_id) {
                return Ok(None);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let seconds = prompt.expires_at.saturating_sub(now);
            if seconds == 0 {
                return Ok(None);
            }
            let mut payload = json!({
                "request_fingerprint":prompt.request_fingerprint,"action":prompt.action,"scope":prompt.scope,"expires_in_seconds":seconds
            });
            if let Some(preview) = super::approvals::safe_preview(&prompt.preview) {
                payload["preview"] = json!(preview);
            }
            addressed(
                &current.address,
                Some(turn_id),
                Some(&prompt.request_id),
                "approval_requested",
                payload,
            )
            .map(Some)
        }
        SessionEvent::ApprovalResolved {
            turn_id,
            request_id,
            request_fingerprint,
            status,
        } => addressed(
            &current.address,
            Some(turn_id),
            Some(request_id),
            "approval_resolved",
            json!({"request_fingerprint":request_fingerprint,"status":status}),
        )
        .map(Some),
        SessionEvent::ReconnectRequired | SessionEvent::StopFailed { .. } => {
            status("reconnect_required")
        }
        SessionEvent::Stopped => status("stopped"),
        SessionEvent::Disconnected => Ok(None),
        SessionEvent::CompletedReceipt { .. }
        | SessionEvent::DeliveryPaused
        | SessionEvent::Revoked
        | SessionEvent::ContinueInTerminal { .. } => Ok(None),
    }
}

#[cfg(test)]
mod relay_tests {
    use super::super::client::BridgeClient;
    use super::super::pair::DeviceIdentity;
    use super::*;
    use crate::auth::Profile;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use tungstenite::{Message, WebSocket};

    fn read(socket: &mut WebSocket<TcpStream>) -> Value {
        let message = socket.read().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    fn write(socket: &mut WebSocket<TcpStream>, id: &str, kind: &str, payload: Value) {
        socket
            .send(Message::text(
                json!({"major":1,"minor":0,"id":id,"type":kind,"payload":payload}).to_string(),
            ))
            .unwrap();
    }

    fn read_session_frame(socket: &mut WebSocket<TcpStream>) -> Value {
        loop {
            let frame = read(socket);
            if frame["type"] != "agent_catalog" {
                return frame;
            }
        }
    }

    #[test]
    fn only_allowlisted_native_preview_is_projected() {
        let root = tempfile::tempdir().unwrap();
        let examples: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let binding: RelayBinding =
            serde_json::from_value(examples["bridge_welcome"]["payload"]["bindings"][0].clone())
                .unwrap();
        let prompt = super::super::approvals::Prompt {
            request_id: journal::random_id().unwrap(),
            request_fingerprint: "fixture-fingerprint".to_owned(),
            action: "Run a shell command".to_owned(),
            scope: "Selected Codex conversation".to_owned(),
            preview: "git status --short".to_owned(),
            expires_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 60,
        };
        let mut event = SessionEvent::ApprovalRequested {
            turn_id: binding.turn_id.clone().unwrap(),
            prompt,
        };
        let allowed = project(&BTreeMap::new(), &binding, &event, root.path())
            .unwrap()
            .unwrap();
        assert_eq!(allowed.payload["preview"], "git status --short");
        let SessionEvent::ApprovalRequested { prompt, .. } = &mut event else {
            unreachable!()
        };
        prompt.preview = "git status --short /secret/path".to_owned();
        let rejected = project(&BTreeMap::new(), &binding, &event, root.path())
            .unwrap()
            .unwrap();
        assert!(rejected.payload.get("preview").is_none());
    }

    #[test]
    fn rejected_input_projects_failure_and_retires_only_its_upload_intent() {
        let root = tempfile::tempdir().unwrap();
        let examples: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let binding: RelayBinding =
            serde_json::from_value(examples["bridge_welcome"]["payload"]["bindings"][0].clone())
                .unwrap();
        let command = journal::random_id().unwrap();
        let turn = binding.turn_id.as_deref().unwrap();
        let session = &binding.address.session_id;
        let commands = BTreeMap::from([(
            command_key(session, &command),
            CommandAddress {
                address: binding.address.clone(),
                kind: "turn".to_owned(),
                source_id: binding.source_id.clone(),
                turn_id: Some(turn.to_owned()),
                request_id: None,
            },
        )]);
        let event = SessionEvent::Rejected { id: command };
        super::super::tools::record_turn(root.path(), session, turn, true).unwrap();
        let result = project(&commands, &binding, &event, root.path())
            .unwrap()
            .unwrap();
        assert_eq!(result.kind, "turn_result");
        assert_eq!(result.address.as_ref(), Some(&binding.address));
        assert_eq!(result.turn_id.as_deref(), Some(turn));
        assert_eq!(result.payload["outcome"], "failed");
        assert_eq!(result.payload["steps"], json!([]));
        assert_eq!(result.payload["results"], json!([]));
        let intent = root.path().join("intent").join(session);
        assert!(!intent.exists());
        let next = journal::random_id().unwrap();
        super::super::tools::record_turn(root.path(), session, &next, true).unwrap();
        project(&commands, &binding, &event, root.path()).unwrap();
        assert_eq!(
            journal::read_optional::<Value>(&intent).unwrap().unwrap(),
            json!({"turn":next,"upload":true})
        );
    }

    #[test]
    fn reconnect_keeps_a_slow_native_start_and_relays_verified_progress() {
        use crate::bridge::{
            adapters::{Source, TurnStatus},
            config::{AgentConfig, Harness, ProfileMode},
            journal::{
                Binding, ControlIdentity, Ownership, PendingCommand, Stage, TurnPreview, VERSION,
            },
            terminal::{ProcessIdentity, SocketIdentity},
        };
        use std::os::unix::net::UnixListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let root = tempfile::tempdir().unwrap();
        let profile = Profile::fixture(
            &format!("http://{}", listener.local_addr().unwrap()),
            root.path().to_owned(),
        );
        let state = StateDir::open(&profile).unwrap();
        let client = BridgeClient::new(&profile, &state, None).unwrap();
        let identity = DeviceIdentity {
            id: journal::random_id().unwrap(),
            secret: "fixture".to_owned(),
        };
        let examples: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let mut welcome = examples["bridge_welcome"]["payload"].clone();
        let mut starting: RelayBinding =
            serde_json::from_value(welcome["bindings"][0].clone()).unwrap();
        starting.status = "starting".to_owned();
        starting.turn_id = None;
        welcome["bindings"] = json!([starting]);
        let mut start: Frame = serde_json::from_value(examples["start_session"].clone()).unwrap();
        start.address = Some(starting.address.clone());
        welcome["pending"] = json!([{
            "type":"start_session","id":start.id,"chat_id":starting.address.chat_id,
            "session_id":starting.address.session_id,"generation":starting.address.generation,
            "revision":starting.address.revision,"source_id":starting.source_id,"seq":"1","stage":"received"
        }]);

        let agent = AgentConfig {
            id: starting.agent_id.clone(),
            alias: "fixture".to_owned(),
            name: "Fixture".to_owned(),
            workspace: root.path().to_owned(),
            workspace_alias: "Fixture".to_owned(),
            mode: ProfileMode::Custom,
            harness: Harness::ClaudeCode,
            binary: "/bin/false".into(),
            model: None,
            codex_home: None,
            claude_home: None,
            claude_development_channel: true,
            claude_channel_plugin: None,
            revision: 1,
        };
        journal::save(&state.root.join("agents.json"), &vec![agent.clone()]).unwrap();
        let worker = ProcessIdentity::read(std::process::id()).unwrap();
        let sessions = state.root.join("sessions");
        journal::private_dir(&sessions).unwrap();
        let dir = sessions.join(&starting.address.session_id);
        journal::private_dir(&dir).unwrap();
        let record_path = dir.join("record.json");
        let mut record = SessionRecord {
            version: VERSION,
            context: state.context.clone(),
            binding: Binding {
                device_id: identity.id.clone(),
                agent_id: agent.id.clone(),
                chat_id: starting.address.chat_id.clone(),
                session_id: starting.address.session_id.clone(),
                generation: 1,
                revision: 1,
            },
            owner: Ownership::Managed,
            agent,
            attachment: None,
            offer_id: None,
            resume_thread: None,
            stage: Stage::Starting,
            starting_worker: Some(worker.clone()),
            control: None,
            authorization: Some("fixture".to_owned()),
            source: None,
            terminal: None,
            last_confirmed_position: 0,
            last_emitted_position: 0,
            last_offered_position: 0,
            deliveries: Default::default(),
            local_path: None,
            pending: None,
            preview: None,
            pending_approval: None,
            stop_command_id: None,
            completed_command_ids: Vec::new(),
            command_outcomes: Default::default(),
            reason: None,
        };
        record.save(&record_path).unwrap();
        let mut saved = RelayJournal::open(&state, &identity.id).unwrap();
        let address = starting.address.clone();
        saved.sessions.insert(
            address.session_id.clone(),
            RelaySession {
                address: address.clone(),
                agent_id: starting.agent_id.clone(),
                source_id: starting.source_id.clone(),
            },
        );
        saved.commands.insert(
            command_key(&address.session_id, &start.id),
            CommandAddress {
                address,
                kind: "start_session".to_owned(),
                source_id: starting.source_id.clone(),
                turn_id: None,
                request_id: None,
            },
        );
        let turn = journal::random_id().unwrap();
        saved.commands.insert(
            command_key(&starting.address.session_id, &turn),
            CommandAddress {
                address: starting.address.clone(),
                kind: "turn".to_owned(),
                source_id: starting.source_id.clone(),
                turn_id: Some(turn.clone()),
                request_id: None,
            },
        );
        saved.save().unwrap();

        let runtime = crate::bridge::adapters::runtime_dir().unwrap();
        let locator = runtime.path().join("native.sock");
        let native = UnixListener::bind(&locator).unwrap();
        let socket = SocketIdentity::read(&locator).unwrap();
        let server = thread::spawn(move || {
            let _native = native;
            let _runtime = runtime;
            for attempt in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut ws = tungstenite::accept(stream).unwrap();
                let hello = read(&mut ws);
                write(
                    &mut ws,
                    hello["id"].as_str().unwrap(),
                    "bridge_welcome",
                    welcome.clone(),
                );
                let reconcile = read(&mut ws);
                assert_eq!(reconcile["type"], "bridge_reconcile");
                assert_eq!(
                    reconcile["payload"]["commands"][0]["disposition"],
                    "retained"
                );
                assert_eq!(reconcile["payload"]["missing_sessions"], json!([]));
                if attempt == 0 {
                    continue;
                }
                let id = reconcile["id"].as_str().unwrap();
                write(&mut ws, id, "bridge_ready", json!({}));
                // The fixture keeps a live process identity, but serves delivery from disk.
                std::fs::remove_file(&locator).unwrap();
                record.stage = Stage::Ready;
                record.starting_worker = None;
                record.source = Some(Source {
                    thread_id: "fixture-native-thread".into(),
                    socket: socket.clone(),
                    process: worker.clone(),
                    profile: None,
                    tools: None,
                });
                record.control = Some(ControlIdentity {
                    socket: socket.clone(),
                    process: worker.clone(),
                    instance: "fixture".into(),
                });
                record.save(&record_path).unwrap();
                loop {
                    let ready = read(&mut ws);
                    if ready["type"] == "agent_catalog" {
                        continue;
                    }
                    assert_eq!(ready["type"], "session_state");
                    assert_eq!(
                        ready["payload"],
                        json!({"source_id":starting.source_id,"status":"ready"})
                    );
                    write(
                        &mut ws,
                        id,
                        "event_receipt",
                        json!({"id":ready["id"],"replay":false}),
                    );
                    break;
                }
                record.pending = Some(PendingCommand {
                    id: turn.clone(),
                    turn_id: turn.clone(),
                    stage: CommandStage::Accepted,
                    harness_turn_id: Some("fixture-native-turn".into()),
                });
                record.preview = Some(TurnPreview {
                    turn_id: turn.clone(),
                    index: 3,
                    text: "verified partial".into(),
                    local_command: Some(LocalCommandStatus::Working),
                });
                record.save(&record_path).unwrap();
                let mut working = starting.clone();
                working.turn_id = Some(turn.clone());
                working.status = "working".into();
                write(
                    &mut ws,
                    id,
                    "bridge_bindings",
                    json!({"bindings":[working]}),
                );
                let fragment = read_session_frame(&mut ws);
                assert_eq!(fragment["type"], "turn_fragment");
                assert_eq!(fragment["turn_id"], turn);
                assert_eq!(
                    fragment["payload"],
                    json!({"index":"3","text":"verified partial","replace":true,
                    "steps":[{"label":"Local command","status":"working"}]})
                );
                assert!(!fragment.to_string().contains("fixture-native"));
                record.preview = None;
                record
                    .enqueue(
                        &record_path,
                        SessionEvent::Completed {
                            id: turn.clone(),
                            turn_id: turn.clone(),
                            harness_turn_id: "fixture-native-turn".into(),
                            text: "verified final".into(),
                            status: TurnStatus::Completed,
                            local_command: Some(LocalCommandStatus::Complete),
                        },
                    )
                    .unwrap();
                let result = read_session_frame(&mut ws);
                assert_eq!(result["type"], "turn_result");
                assert_eq!(result["payload"]["text"], "verified final");
                assert_eq!(
                    result["payload"]["steps"],
                    json!([{"label":"Local command","status":"complete"}])
                );
                write(
                    &mut ws,
                    id,
                    "event_receipt",
                    json!({"id":result["id"],"replay":false}),
                );
                write(
                    &mut ws,
                    id,
                    "error",
                    json!({"code":"connected_disabled","message":"disabled"}),
                );
            }
        });
        assert_eq!(
            client.run(identity).unwrap_err().code(),
            "connected_disabled"
        );
        server.join().unwrap();
    }

    #[test]
    fn replayed_received_turn_without_session_handoff_is_outcome_unknown() {
        use crate::bridge::terminal::ProcessIdentity;

        let origin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let root = tempfile::tempdir().unwrap();
        let profile = Profile::fixture(
            &format!("http://{}", origin.local_addr().unwrap()),
            root.path().to_owned(),
        );
        let state = StateDir::open(&profile).unwrap();
        let client = BridgeClient::new(&profile, &state, None).unwrap();
        let identity = DeviceIdentity {
            id: journal::random_id().unwrap(),
            secret: "fixture".to_owned(),
        };
        let examples: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let mut welcome = examples["bridge_welcome"]["payload"].clone();
        welcome["pending"][0]["stage"] = json!("received");
        let item: Pending = serde_json::from_value(welcome["pending"][0].clone()).unwrap();
        let binding: RelayBinding = serde_json::from_value(welcome["bindings"][0].clone()).unwrap();
        let mut receipt = examples["command_stage"].clone();
        receipt["payload"]["stage"] = json!("received");

        let process = ProcessIdentity::read(std::process::id()).unwrap();
        let record: SessionRecord = serde_json::from_value(json!({
            "version":journal::VERSION,"context":state.context,"owner":"managed","stage":"ready",
            "binding":{
                "device_id":identity.id,"agent_id":binding.agent_id,"chat_id":item.address.chat_id,
                "session_id":item.address.session_id,"generation":1,"revision":1
            },
            "agent":{
                "id":binding.agent_id,"alias":"fixture","name":"Fixture","workspace":root.path(),
                "workspace_alias":"Fixture","mode":"custom","harness":"codex",
                "binary":"/bin/false","revision":1
            },
            "source":{
                "thread_id":"verified-thread","process":process,
                "socket":{"path":"/fixture/source","locator":"/fixture/source","device":0,"inode":0}
            },
            "last_confirmed_position":0,"completed_command_ids":[]
        }))
        .unwrap();
        let sessions = state.root.join("sessions");
        journal::private_dir(&sessions).unwrap();
        let dir = sessions.join(&item.address.session_id);
        journal::private_dir(&dir).unwrap();
        record.save(&dir.join("record.json")).unwrap();
        let mut relay = RelayJournal::open(&state, &identity.id).unwrap();
        let session = RelaySession {
            address: item.address.clone(),
            agent_id: binding.agent_id,
            source_id: binding.source_id,
        };
        assert!(session.exact(&record, &identity.id));
        assert!(record.source.as_ref().unwrap().process.is_live());
        assert!(record.pending.is_none() && record.command_outcomes.is_empty());
        relay
            .sessions
            .insert(item.address.session_id.clone(), session);
        relay.commands.insert(
            command_key(&item.address.session_id, &item.id),
            CommandAddress {
                address: item.address.clone(),
                kind: item.kind.clone(),
                source_id: item.source_id.clone(),
                turn_id: item.turn_id.clone(),
                request_id: None,
            },
        );
        relay
            .enqueue(Outgoing {
                frame: serde_json::from_value(receipt.clone()).unwrap(),
                position: None,
            })
            .unwrap();

        let server = thread::spawn(move || {
            let (stream, _) = origin.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            let hello = read(&mut ws);
            write(
                &mut ws,
                hello["id"].as_str().unwrap(),
                "bridge_welcome",
                welcome,
            );
            assert_eq!(read(&mut ws), receipt);
            let reconcile = read(&mut ws);
            let id = reconcile["id"].as_str().unwrap();
            write(
                &mut ws,
                id,
                "event_receipt",
                json!({"id":receipt["id"],"replay":true}),
            );
            write(&mut ws, id, "bridge_ready", json!({}));
            write(
                &mut ws,
                id,
                "error",
                json!({"code":"connected_disabled","message":"disabled"}),
            );
            reconcile
        });
        assert_eq!(
            client.run(identity).unwrap_err().code(),
            "connected_disabled"
        );
        let reconcile = server.join().unwrap();
        assert_eq!(reconcile["type"], "bridge_reconcile");
        assert_eq!(
            reconcile["payload"],
            json!({
                "commands":[{
                    "id":item.id,"session_id":item.address.session_id,"generation":item.address.generation,
                    "revision":item.address.revision,"source_id":item.source_id,"disposition":"outcome_unknown"
                }],
                "missing_sessions":[]
            })
        );
    }

    #[test]
    fn unacknowledged_events_replay_with_the_same_identity() {
        let origin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::fixture(
            &format!("http://{}", origin.local_addr().unwrap()),
            directory.path().to_owned(),
        );
        let state = StateDir::open(&profile).unwrap();
        let secret = "synthetic-private-bearer";
        let identity = DeviceIdentity {
            id: journal::random_id().unwrap(),
            secret: secret.to_owned(),
        };
        let client = BridgeClient::new(&profile, &state, None).unwrap();
        let mut relay = RelayJournal::open(&state, &identity.id).unwrap();
        let example: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let durable: Frame = serde_json::from_value(example["command_stage"].clone()).unwrap();
        relay
            .enqueue(Outgoing {
                frame: durable.clone(),
                position: None,
            })
            .unwrap();

        let thread = thread::spawn(move || {
            for attempt in 0..2 {
                let (stream, _) = origin.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut ws = tungstenite::accept_hdr(
                    stream,
                    |request: &tungstenite::handshake::server::Request,
                     response: tungstenite::handshake::server::Response| {
                        assert_eq!(request.uri().path(), "/api/connected/bridge");
                        assert!(request.uri().query().is_none());
                        assert!(request.headers().get("Origin").is_none());
                        assert_eq!(
                            request.headers()["Authorization"],
                            "Bearer synthetic-private-bearer"
                        );
                        Ok(response)
                    },
                )
                .unwrap();
                let hello = read(&mut ws);
                assert_eq!(hello["type"], "bridge_hello");
                let hello_id = hello["id"].as_str().unwrap();
                let binding = example["bridge_welcome"]["payload"]["bindings"][0].clone();
                let pending = example["bridge_welcome"]["payload"]["pending"][0].clone();
                write(
                    &mut ws,
                    hello_id,
                    "bridge_welcome",
                    json!({"bindings":[binding],"pending":[pending]}),
                );
                let replay = read(&mut ws);
                assert_eq!(replay, example["command_stage"]);
                assert!(!replay.to_string().contains(secret));
                let reconcile = read(&mut ws);
                assert_eq!(reconcile["type"], "bridge_reconcile");
                assert_eq!(
                    reconcile["payload"]["commands"][0]["disposition"],
                    "retained"
                );
                if attempt == 0 {
                    continue;
                } // close before acknowledgement
                let id = reconcile["id"].as_str().unwrap();
                write(
                    &mut ws,
                    id,
                    "event_receipt",
                    json!({"id":replay["id"],"replay":true}),
                );
                write(&mut ws, id, "bridge_ready", json!({}));
                write(
                    &mut ws,
                    id,
                    "error",
                    json!({"code":"connected_disabled","message":"disabled"}),
                );
            }
        });
        let error = client.run(identity).unwrap_err();
        assert_eq!(error.code(), "connected_disabled");
        thread.join().unwrap();
        let persisted: RelayJournal = journal::read_optional(&relay.path).unwrap().unwrap();
        assert!(persisted.outbox.is_empty());
    }
}
