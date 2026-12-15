use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::TryRecvError,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::api::{Error, Result};

use super::{
    adapters::{
        self, AdapterCommand, AdapterEvent, LaunchSpec, LiveSession, LocalCommandStatus, Source,
        TurnStatus,
    },
    approvals::{ApprovalOutcome, Decision, Prompt},
    config::{AgentConfig, StateDir},
    delivery::{Deliveries, Delivery},
    journal::{
        self, Binding, CommandStage, ControlIdentity, JournalContext, Offer, Ownership,
        PendingApproval, PendingCommand, RecordedOutcome, SessionRecord, Stage, TurnPreview,
        VERSION,
    },
    terminal::{ProcessIdentity, SocketIdentity, owner_uid},
};

const MAX_CONTROL_FRAME: u64 = 2 * 1024 * 1024;
// Website text has its own 32 KiB budget. The worker also receives bounded
// references and an optional draft in the same local user message.
pub(super) const MAX_LOCAL_TURN: usize = 1024 * 1024;
const PROCESS_TIMEOUT: Duration = Duration::from_secs(45);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const OFFER_TTL: u64 = 600;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionCommand {
    Send {
        id: String,
        turn_id: String,
        text: String,
    },
    Interrupt {
        id: String,
        turn_id: String,
    },
    Stop {
        id: String,
    },
    Disconnect {
        id: String,
    },
    Revoke {
        id: String,
    },
    ApprovalDecision {
        id: String,
        turn_id: String,
        request_id: String,
        request_fingerprint: String,
        decision: Decision,
    },
}

impl SessionCommand {
    fn id(&self) -> &str {
        match self {
            Self::Send { id, .. }
            | Self::Interrupt { id, .. }
            | Self::Stop { id }
            | Self::Disconnect { id }
            | Self::ApprovalDecision { id, .. }
            | Self::Revoke { id } => id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEvent {
    Accepted {
        id: String,
    },
    Started {
        id: String,
        turn_id: String,
        harness_turn_id: String,
    },
    Completed {
        id: String,
        turn_id: String,
        harness_turn_id: String,
        text: String,
        status: TurnStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_command: Option<LocalCommandStatus>,
    },
    Busy {
        id: String,
    },
    Rejected {
        id: String,
    },
    CompletedReceipt {
        id: String,
    },
    OutcomeUnknown {
        id: String,
    },
    ApprovalRequested {
        turn_id: String,
        #[serde(flatten)]
        prompt: Prompt,
    },
    ApprovalResolved {
        turn_id: String,
        request_id: String,
        request_fingerprint: String,
        status: ApprovalOutcome,
    },
    ReconnectRequired,
    DeliveryPaused,
    ContinueInTerminal {
        id: String,
    },
    StopFailed {
        reason: String,
    },
    Stopped,
    Disconnected,
    Revoked,
}

fn recorded_event(record: &SessionRecord, id: &str) -> Option<SessionEvent> {
    let id = id.to_owned();
    if record.completed_command_ids.contains(&id) {
        return Some(SessionEvent::CompletedReceipt { id });
    }
    if let Some(pending) = record.pending.as_ref().filter(|pending| pending.id == id) {
        return Some(match (&pending.stage, &pending.harness_turn_id) {
            (CommandStage::Accepted, Some(harness_turn_id)) => SessionEvent::Started {
                id,
                turn_id: pending.turn_id.clone(),
                harness_turn_id: harness_turn_id.clone(),
            },
            (CommandStage::OutcomeUnknown, _) => SessionEvent::OutcomeUnknown { id },
            _ => SessionEvent::Accepted { id },
        });
    }
    Some(match record.command_outcomes.get(&id)? {
        RecordedOutcome::Accepted => SessionEvent::Accepted { id },
        RecordedOutcome::Completed => SessionEvent::CompletedReceipt { id },
        RecordedOutcome::Busy => SessionEvent::Busy { id },
        RecordedOutcome::OutcomeUnknown => SessionEvent::OutcomeUnknown { id },
        RecordedOutcome::Disconnected => SessionEvent::Disconnected,
        RecordedOutcome::Revoked => SessionEvent::Revoked,
        RecordedOutcome::ContinueInTerminal => SessionEvent::ContinueInTerminal { id },
        RecordedOutcome::Stopped => SessionEvent::Stopped,
        RecordedOutcome::StopFailed { reason } => SessionEvent::StopFailed {
            reason: reason.clone(),
        },
        RecordedOutcome::ApprovalResolved {
            turn_id,
            request_id,
            request_fingerprint,
            status,
        } => SessionEvent::ApprovalResolved {
            turn_id: turn_id.clone(),
            request_id: request_id.clone(),
            request_fingerprint: request_fingerprint.clone(),
            status: *status,
        },
    })
}

#[derive(Deserialize, Serialize)]
struct Request {
    version: u16,
    context: JournalContext,
    binding: Binding,
    instance: String,
    authorization: String,
    #[serde(flatten)]
    action: RequestAction,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RequestAction {
    Inspect,
    Recover,
    Dispatch { command: SessionCommand },
    Poll { ack: u64 },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    Ready { instance: String, binding: Binding },
    Inactive { instance: String, binding: Binding },
    Event { event: SessionEvent },
    Events { events: Vec<Delivery> },
    Denied,
}

pub struct SessionHost {
    pub record: SessionRecord,
    acknowledged: u64,
}

impl SessionHost {
    pub(super) fn from_record(record: SessionRecord) -> Self {
        Self {
            acknowledged: record.last_confirmed_position,
            record,
        }
    }

    pub fn recover(record: SessionRecord) -> Result<Self> {
        let terminal = matches!(
            record.stage,
            Stage::Stopped | Stage::Disconnected | Stage::Revoked
        );
        if record.version != VERSION
            || (!terminal
                && !matches!(
                    record.stage,
                    Stage::Ready | Stage::Stopping | Stage::ReconnectRequired
                ))
        {
            return Err(reconnect());
        }
        let host = Self::from_record(record);
        if terminal {
            return Ok(host);
        }
        host.verify(RequestAction::Inspect)?;
        Ok(host)
    }

    fn verify(&self, action: RequestAction) -> Result<()> {
        let inspect = matches!(&action, RequestAction::Inspect);
        match self.request(action)? {
            Reply::Ready { instance, binding }
                if instance == self.control()?.instance && binding == self.record.binding =>
            {
                Ok(())
            }
            Reply::Inactive { instance, binding }
                if inspect
                    && self.record.stage == Stage::ReconnectRequired
                    && instance == self.control()?.instance
                    && binding == self.record.binding =>
            {
                Ok(())
            }
            _ => Err(reconnect()),
        }
    }

    pub fn dispatch(&self, command: SessionCommand) -> Result<SessionEvent> {
        if let Some(record) = self.terminal_record()? {
            if record.stage == Stage::Stopped
                && let SessionCommand::Revoke { id } = &command
            {
                require_id(id)?;
                let owner = Self::from_record(record);
                if let Ok(Reply::Event { event }) = owner.request(RequestAction::Dispatch {
                    command: command.clone(),
                }) {
                    return Ok(event);
                }
                return self.with_spool_record(|path, record| {
                    if record.stage != Stage::Stopped {
                        return Err(reconnect());
                    }
                    revoke(record, id.clone(), path)
                });
            }
            return recorded_event(&record, command.id()).ok_or_else(reconnect);
        }
        match self.request(RequestAction::Dispatch { command })? {
            Reply::Event { event } => Ok(event),
            _ => Err(Error::new(
                6,
                "local_command_rejected",
                "The session rejected the local command.",
            )),
        }
    }

    /// Read without acknowledging. The bridge acknowledges only after relay receipt.
    #[allow(dead_code)] // Used by the relay transport.
    pub fn poll(&mut self, timeout: Duration) -> Result<Vec<SessionEvent>> {
        Ok(self
            .poll_deliveries(timeout)?
            .into_iter()
            .map(|entry| entry.event)
            .collect())
    }

    #[allow(dead_code)] // Used by the relay transport.
    pub fn poll_deliveries(&self, timeout: Duration) -> Result<Vec<Delivery>> {
        let deadline = Instant::now() + timeout;
        loop {
            let events = self.deliveries(self.acknowledged)?;
            let now = Instant::now();
            if !events.is_empty() || now >= deadline {
                return Ok(events);
            }
            thread::sleep((deadline - now).min(Duration::from_millis(25)));
        }
    }

    #[allow(dead_code)] // Used by the relay transport.
    pub fn acknowledge(&mut self, position: u64) -> Result<()> {
        if position > self.acknowledged {
            self.deliveries(position)?;
            self.acknowledged = position;
        }
        Ok(())
    }

    fn deliveries(&self, ack: u64) -> Result<Vec<Delivery>> {
        let read_saved = || {
            self.with_spool_record(|path, record| {
                let state = StateDir {
                    root: path.ancestors().nth(3).ok_or_else(reconnect)?.to_owned(),
                    context: record.context.clone(),
                };
                let _agent_lock = state.lock_agents()?;
                poll_record(record, path, ack, state.agent_is_current(&record.agent))
            })
        };
        match self.request(RequestAction::Poll { ack }) {
            Ok(Reply::Events { events }) => Ok(events),
            _ => read_saved(),
        }
    }

    fn terminal_record(&self) -> Result<Option<SessionRecord>> {
        let Some(path) = &self.record.local_path else {
            return Ok(matches!(
                self.record.stage,
                Stage::Stopped | Stage::Disconnected | Stage::Revoked
            )
            .then(|| self.record.clone()));
        };
        let record = SessionRecord::load(path)?;
        if record.binding != self.record.binding || record.context != self.record.context {
            return Err(reconnect());
        }
        Ok(matches!(
            record.stage,
            Stage::Stopped | Stage::Disconnected | Stage::Revoked
        )
        .then_some(record))
    }

    fn with_spool_record<T>(
        &self,
        action: impl FnOnce(&Path, &mut SessionRecord) -> Result<T>,
    ) -> Result<T> {
        let path = self.record.local_path.as_deref().ok_or_else(reconnect)?;
        // A launcher also takes launch.lock before publishing its record. An
        // offline ACK must not get overwritten by a simultaneous worker spawn.
        let _launch_lock = journal::try_lock(&path.with_file_name("launch.lock"))?;
        let _worker_lock = journal::try_lock(&path.with_file_name("worker.lock"))?;
        let mut record = SessionRecord::load(path)?;
        if record.binding != self.record.binding
            || record.context != self.record.context
            || matches!(
                record.stage,
                Stage::Starting | Stage::Disconnected | Stage::Revoked
            )
        {
            return Err(reconnect());
        }
        action(path, &mut record)
    }

    fn control(&self) -> Result<&ControlIdentity> {
        self.record.control.as_ref().ok_or_else(reconnect)
    }

    fn request(&self, action: RequestAction) -> Result<Reply> {
        let control = self.control()?;
        let (stream, _) = control.socket.connect(Some(&control.process))?;
        let mut stream = timed(stream)?;
        if matches!(action, RequestAction::Recover) {
            stream
                .set_read_timeout(Some(PROCESS_TIMEOUT))
                .map_err(|_| reconnect())?;
        }
        let authorization = self.record.authorization.as_ref().ok_or_else(reconnect)?;
        write_frame(
            &mut stream,
            &Request {
                version: VERSION,
                context: self.record.context.clone(),
                binding: self.record.binding.clone(),
                instance: control.instance.clone(),
                authorization: authorization.clone(),
                action,
            },
        )?;
        read_frame(&mut stream)
    }
}

pub fn local_binding(agent: &AgentConfig) -> Result<Binding> {
    Ok(Binding {
        device_id: journal::random_id()?,
        agent_id: agent.id.clone(),
        generation: 1,
        chat_id: journal::random_id()?,
        session_id: journal::random_id()?,
        revision: 1,
    })
}

impl StateDir {
    pub fn share(
        &self,
        agent: &AgentConfig,
        path: &Path,
        thread: &str,
        device_id: Option<String>,
    ) -> Result<Offer> {
        let source = adapters::for_harness(agent.harness)?.verify_source(agent, path, thread)?;
        let folder = self.root.join("offers");
        journal::private_dir(&folder)?;
        let offer = Offer {
            id: journal::random_id()?,
            context: self.context.clone(),
            device_id,
            agent_id: agent.id.clone(),
            profile_revision: agent.revision,
            expires_at: unix_now()? + OFFER_TTL,
            source,
        };
        journal::save(&folder.join(format!("{}.json", offer.id)), &offer)?;
        Ok(offer)
    }

    pub fn start(&self, agent: AgentConfig, binding: Binding) -> Result<SessionRecord> {
        self.launch(agent, binding, None, None)
    }

    pub fn consume_offer(&self, offer_id: &str, binding: Option<Binding>) -> Result<SessionRecord> {
        require_id(offer_id)?;
        let folder = self.root.join("offers");
        journal::private_dir(&folder)?;
        let _lock = journal::lock(&folder.join("consume.lock"))?;
        if let Some(binding) = &binding {
            let existing = self.record_path(&binding.session_id)?;
            if existing.exists() {
                let record = self.record(&binding.session_id)?;
                return existing_launch(record, binding, Some(offer_id));
            }
        }
        let path = folder.join(format!("{offer_id}.json"));
        let offer: Offer = journal::read_optional(&path)?.ok_or_else(offer_unavailable)?;
        if offer.id != offer_id
            || offer.context != self.context
            || offer.expires_at <= unix_now()?
            || binding.as_ref().is_some_and(|binding| {
                offer.device_id.as_deref() != Some(binding.device_id.as_str())
            })
        {
            return Err(offer_unavailable());
        }
        let agent = self.agent(&offer.source.agent.alias)?;
        if agent.id != offer.agent_id || agent.revision != offer.profile_revision {
            return Err(offer_unavailable());
        }
        let binding = match binding {
            Some(binding) => binding,
            None => local_binding(&agent)?,
        };
        let record = self.launch(agent, binding, Some((offer.id, offer.source)), None)?;
        fs::remove_file(path).map_err(|_| Error::local("Could not retire the local offer."))?;
        Ok(record)
    }

    pub fn resume(
        &self,
        agent: AgentConfig,
        binding: Binding,
        source: &SessionRecord,
    ) -> Result<SessionRecord> {
        if source.owner != Ownership::Managed
            || source.agent.revision != agent.revision
            || source.binding.agent_id != binding.agent_id
            || source.binding.chat_id != binding.chat_id
            || source.binding.device_id != binding.device_id
        {
            return Err(reconnect());
        }
        let native = source.source.as_ref().ok_or_else(reconnect)?;
        if source.has_live_processes() {
            return Err(reconnect());
        }
        self.launch(agent, binding, None, Some(native.thread_id.clone()))
    }

    pub fn offer_source_id(&self, offer: &Offer) -> Result<String> {
        let _lock = journal::lock(&self.root.join("source-salt.lock"))?;
        let path = self.root.join("source-salt.json");
        let salt: String = match journal::read_optional(&path)? {
            Some(salt) => salt,
            None => {
                let salt = journal::random_token::<32>()?;
                journal::save(&path, &salt)?;
                salt
            }
        };
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let digest = Sha256::digest(format!(
            "{}:{}:{}",
            salt, offer.agent_id, offer.source.source.thread_id
        ));
        Ok(URL_SAFE_NO_PAD.encode(&digest[..16]))
    }

    fn launch(
        &self,
        agent: AgentConfig,
        binding: Binding,
        offer: Option<(String, adapters::AttachSpec)>,
        resume_thread: Option<String>,
    ) -> Result<SessionRecord> {
        if binding.agent_id != agent.id || !self.agent_is_current(&agent) {
            return Err(Error::new(
                6,
                "profile_changed",
                "The selected local agent has changed.",
            ));
        }
        let path = self.record_path(&binding.session_id)?;
        let dir = path.parent().expect("session record has a directory");
        let launch_lock = journal::lock(&dir.join("launch.lock"))?;
        if path.exists() {
            let record = self.verify_record(&binding.session_id, reconcile_startup(&path)?)?;
            let offer_id = offer.as_ref().map(|(id, _)| id.as_str());
            return existing_launch(record, &binding, offer_id);
        }
        let (offer_id, attachment) = match offer {
            Some((id, attachment)) => (Some(id), Some(attachment)),
            None => (None, None),
        };
        let mut record = SessionRecord {
            version: VERSION,
            context: self.context.clone(),
            binding,
            owner: if attachment.is_some() {
                Ownership::External
            } else {
                Ownership::Managed
            },
            agent,
            attachment,
            offer_id,
            resume_thread,
            stage: Stage::Starting,
            starting_worker: None,
            control: None,
            authorization: Some(journal::random_token::<32>()?),
            source: None,
            terminal: None,
            last_confirmed_position: 0,
            last_emitted_position: 0,
            last_offered_position: 0,
            deliveries: Deliveries::default(),
            local_path: None,
            pending: None,
            preview: None,
            pending_approval: None,
            stop_command_id: None,
            completed_command_ids: Vec::new(),
            command_outcomes: Default::default(),
            reason: None,
        };
        self.spawn_session_worker(&path, &mut record, launch_lock)
    }

    /// Refresh the private record and reconnect a worker to the same live source.
    /// This never creates or resumes a conversation.
    pub fn recover_host(&self, id: &str) -> Result<SessionHost> {
        let path = self.record_path(id)?;
        let record = self.record(id)?;
        if let Some(host) = self.recover_current_host(record)? {
            return Ok(host);
        }
        let launch_lock = journal::lock(&path.with_file_name("launch.lock"))?;
        let mut record = self.verify_record(id, reconcile_startup(&path)?)?;
        if let Some(host) = self.recover_current_host(record.clone())? {
            return Ok(host);
        }
        if !matches!(
            record.stage,
            Stage::Ready | Stage::Stopping | Stage::ReconnectRequired
        ) || record.source.is_none()
            || record
                .control
                .as_ref()
                .is_some_and(|control| control.process.is_live())
            || !self.agent_is_current(&record.agent)
        {
            return Err(reconnect());
        }
        record.stage = Stage::Starting;
        record.starting_worker = None;
        record.control = None;
        record.authorization = Some(journal::random_token::<32>()?);
        record.reason = None;
        for outcome in record.command_outcomes.values_mut() {
            if *outcome == RecordedOutcome::Accepted {
                *outcome = RecordedOutcome::OutcomeUnknown;
            }
        }
        let record = self.spawn_session_worker(&path, &mut record, launch_lock)?;
        SessionHost::recover(record)
    }

    /// Reach durable delivery state independently of native source recovery.
    #[allow(dead_code)] // Used by the relay transport.
    pub fn delivery_host(&self, id: &str) -> Result<SessionHost> {
        self.record(id).map(SessionHost::from_record)
    }

    fn recover_current_host(&self, record: SessionRecord) -> Result<Option<SessionHost>> {
        if matches!(
            record.stage,
            Stage::Stopped | Stage::Disconnected | Stage::Revoked
        ) {
            return SessionHost::recover(record).map(Some);
        }
        if !record
            .control
            .as_ref()
            .is_some_and(|control| control.process.is_live())
        {
            return Ok(None);
        }
        let host = SessionHost::from_record(record);
        host.verify(RequestAction::Recover)?;
        self.record(&host.record.binding.session_id)
            .and_then(SessionHost::recover)
            .map(Some)
    }

    fn spawn_session_worker(
        &self,
        path: &Path,
        record: &mut SessionRecord,
        launch_lock: File,
    ) -> Result<SessionRecord> {
        let config = self
            .root
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| Error::local("No CLI configuration directory is available."))?;
        let binary = std::env::current_exe()
            .map_err(|_| Error::local("Could not resolve the CLI executable."))?;
        let mut command = Command::new(binary);
        command.env_clear().env("IRICH_CONFIG_DIR", config);
        for key in [
            "HOME",
            "PATH",
            "LANG",
            "TERM",
            "USER",
            "LOGNAME",
            "XDG_CONFIG_HOME",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        // SAFETY: setsid is async-signal-safe and does not access Rust runtime state.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
            .args([
                "--origin",
                &self.context.origin,
                "--profile",
                &self.context.profile,
                "bridge",
                "session-worker",
                &record.binding.session_id,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_worker(&mut command, path, record)?;
        drop(launch_lock);
        let result = wait_for_launch(path, &mut child, Instant::now() + PROCESS_TIMEOUT);
        let path = path.to_owned();
        thread::spawn(move || {
            if child.wait().is_ok() {
                let _ = observe_record(&path);
            }
        });
        result
    }

    pub fn record(&self, id: &str) -> Result<SessionRecord> {
        let record = observe_record(&self.record_path(id)?)?;
        self.verify_record(id, record)
    }

    fn verify_record(&self, id: &str, record: SessionRecord) -> Result<SessionRecord> {
        if record.context != self.context || record.binding.session_id != id {
            return Err(reconnect());
        }
        Ok(record)
    }

    pub fn session_records(&self) -> Result<Vec<SessionRecord>> {
        let mut records = Vec::new();
        for directory in journal::entries(&self.root.join("sessions"))? {
            let path = directory.join("record.json");
            if path.is_file() {
                let record = observe_record(&path)?;
                if record.context != self.context {
                    return Err(reconnect());
                }
                records.push(record);
            }
        }
        Ok(records)
    }

    pub fn offers(&self) -> Result<Vec<Offer>> {
        let now = unix_now()?;
        let agents = self.agents()?;
        let mut offers = Vec::new();
        for path in journal::entries(&self.root.join("offers"))? {
            if path.extension().is_some_and(|ext| ext == "json")
                && let Some(offer) = journal::read_optional::<Offer>(&path)?
                && offer.context == self.context
                && offer.expires_at > now
                && agents.iter().any(|agent| {
                    agent.id == offer.agent_id && agent.revision == offer.profile_revision
                })
            {
                offers.push(offer);
            }
        }
        Ok(offers)
    }

    fn record_path(&self, id: &str) -> Result<PathBuf> {
        require_id(id)?;
        let folder = self.root.join("sessions");
        journal::private_dir(&folder)?;
        let directory = folder.join(id);
        journal::private_dir(&directory)?;
        Ok(directory.join("record.json"))
    }
}

fn existing_launch(
    record: SessionRecord,
    binding: &Binding,
    offer_id: Option<&str>,
) -> Result<SessionRecord> {
    let owner = if offer_id.is_some() {
        Ownership::External
    } else {
        Ownership::Managed
    };
    if &record.binding != binding || record.offer_id.as_deref() != offer_id || record.owner != owner
    {
        return Err(Error::new(
            6,
            "session_exists",
            "That session ID already has a different local binding.",
        ));
    }
    Ok(record)
}

// The launcher holds launch.lock until the child identity is durable. The worker
// takes the same lock before reading its record or starting a harness.
fn spawn_worker(command: &mut Command, path: &Path, record: &mut SessionRecord) -> Result<Child> {
    record.save(path)?;
    let Ok(mut child) = command.spawn() else {
        let reason = "Could not start the local session worker.";
        mark_start_failed(path, record, reason)?;
        return Err(Error::local(reason));
    };
    let published = ProcessIdentity::read(child.id()).and_then(|identity| {
        record.starting_worker = Some(identity);
        record.save(path)
    });
    if let Err(error) = published {
        // The owned child has not passed the launch lock or verified its record.
        let _ = child.kill();
        let _ = child.wait();
        mark_start_failed(path, record, "Could not publish the local worker identity.")?;
        return Err(error);
    }
    Ok(child)
}

fn observe_record(path: &Path) -> Result<SessionRecord> {
    let record = SessionRecord::load(path)?;
    if record.stage != Stage::Starting {
        return Ok(record);
    }
    let _lock = journal::lock(&path.with_file_name("launch.lock"))?;
    reconcile_startup(path)
}

// The caller holds launch.lock, which prevents a new worker from activating.
fn reconcile_startup(path: &Path) -> Result<SessionRecord> {
    let mut record = SessionRecord::load(path)?;
    if record.stage == Stage::Starting
        && !record
            .starting_worker
            .as_ref()
            .is_some_and(ProcessIdentity::is_live)
    {
        // A worker may have persisted its final state just before exiting.
        record = SessionRecord::load(path)?;
        if record.stage == Stage::Starting {
            mark_start_failed(path, &mut record, "The local worker exited during startup.")?;
        }
    }
    Ok(record)
}

fn mark_start_failed(path: &Path, record: &mut SessionRecord, reason: &str) -> Result<()> {
    record.stage = Stage::ReconnectRequired;
    record.starting_worker = None;
    record.authorization = None;
    record.reason = Some(reason.into());
    record.save(path)
}

fn wait_for_launch(path: &Path, child: &mut Child, deadline: Instant) -> Result<SessionRecord> {
    loop {
        let record = SessionRecord::load(path)?;
        match record.stage {
            Stage::Ready => {
                if SessionHost::recover(record.clone()).is_ok() {
                    return Ok(record);
                }
            }
            Stage::ReconnectRequired => {
                return Err(Error::new(
                    6,
                    "reconnect_required",
                    record
                        .reason
                        .unwrap_or_else(|| "The local session requires verification.".into()),
                ));
            }
            _ => {}
        }

        if child.try_wait().map_err(|_| reconnect())?.is_some() {
            let final_record = observe_record(path)?;
            return Err(Error::new(
                6,
                "reconnect_required",
                final_record
                    .reason
                    .unwrap_or_else(|| "The local worker exited during startup.".into()),
            ));
        }
        if Instant::now() >= deadline {
            // The waiting budget is independent of the worker's lifetime. The caller
            // can poll this exact record while the existing worker finishes startup.
            return Ok(record);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

pub fn worker(state: &StateDir, id: &str) -> Result<()> {
    let path = state.record_path(id)?;
    let launch_lock = journal::lock(&path.with_file_name("launch.lock"))?;
    let _lock = journal::try_lock(&path.with_file_name("worker.lock"))?;
    let mut record = state.verify_record(id, SessionRecord::load(&path)?)?;
    let process = ProcessIdentity::read(std::process::id())?;
    if record.stage != Stage::Starting
        || record.authorization.is_none()
        || record.starting_worker.as_ref() != Some(&process)
    {
        return Err(reconnect());
    }
    drop(launch_lock);
    let result = run_worker(state, &path, &mut record);
    if let Err(error) = &result {
        record.reason = Some(error.message().to_owned());
        record.stage = Stage::ReconnectRequired;
        record.starting_worker = None;
        record.authorization = None;
        record.control = None;
        if let Some(pending) = &mut record.pending {
            pending.stage = CommandStage::OutcomeUnknown;
        }
        record.save(&path)?;
    }
    result
}

fn run_worker(state: &StateDir, path: &Path, record: &mut SessionRecord) -> Result<()> {
    let runtime = adapters::runtime_dir()?;
    let socket_path = runtime.path().join("session.sock");
    let listener = UnixListener::bind(&socket_path)
        .map_err(|_| Error::local("Could not open a private local session socket."))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::local("Could not restrict the local session socket."))?;
    listener.set_nonblocking(true).map_err(|_| reconnect())?;
    let control = ControlIdentity {
        socket: SocketIdentity::read(&socket_path)?,
        process: ProcessIdentity::read(std::process::id())?,
        instance: journal::random_id()?,
    };

    let adapter = adapters::for_harness(record.agent.harness)?;
    let recovering = record.source.is_some();
    let (live, _claim) = match (record.source.clone(), record.attachment.clone()) {
        (Some(source), _) => {
            let claim = claim_source(&record.agent, &source)?;
            let live = reattach(record, source)?;
            (live, claim)
        }
        (None, Some(spec)) => {
            let claim = claim_source(&record.agent, &spec.source)?;
            (adapter.connect(spec)?, claim)
        }
        (None, None) => {
            let agent = record.agent.clone();
            let started = adapter.start(LaunchSpec {
                agent,
                runtime_dir: runtime.path().to_owned(),
                private_state: state
                    .root
                    .parent()
                    .and_then(Path::parent)
                    .expect("CLI configuration root")
                    .to_owned(),
                model: record.agent.model.clone(),
                resume_thread: record.resume_thread.clone(),
                tools: journal::read_optional::<serde_json::Value>(
                    &state.root.join("device.json"),
                )?
                .filter(|identity| identity["id"] == record.binding.device_id)
                .map(|_| super::tools::Scope {
                    root: state.root.clone(),
                    session: record.binding.session_id.clone(),
                }),
                terminal_ready: &mut |terminal| {
                    record.terminal = Some(terminal.clone());
                    record.save(path)
                },
            });
            let live = match started {
                Ok(live) => live,
                Err(error) => {
                    if record
                        .terminal
                        .as_ref()
                        .is_some_and(|terminal| terminal.is_live())
                    {
                        let _ = runtime.keep();
                        let _ = fs::remove_file(socket_path);
                    }
                    return Err(error);
                }
            };
            match claim_source(&record.agent, &live.source) {
                Ok(claim) => (live, claim),
                Err(error) => {
                    abandon_launch(&live, runtime, &socket_path);
                    return Err(error);
                }
            }
        }
    };
    let published = (|| {
        let _agent_lock = state.lock_agents()?;
        if !state.agent_is_current(&record.agent) || !live.is_operational() {
            return Err(reconnect());
        }
        record.stage = Stage::Ready;
        record.starting_worker = None;
        record.source = Some(live.source.clone());
        record.terminal = live.terminal.clone();
        record.control = Some(control);
        record.save(path)
    })();
    if let Err(error) = published {
        if record.owner == Ownership::Managed && !recovering {
            abandon_launch(&live, runtime, &socket_path);
        }
        return Err(error);
    }

    let mut active = Worker {
        live,
        closing: false,
        adapter_ended: false,
        detach_pending: false,
        owned_stop: None,
    };
    if recovering {
        active.settle_recovery(record, path)?;
    }
    let result = (|| {
        loop {
            active.drain(record, path)?;
            active.send_detach();
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = active.client(stream, state, record, path);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return Err(reconnect()),
            }
            if active.closing
                && active.adapter_ended
                && matches!(
                    record.stage,
                    Stage::Stopped | Stage::Disconnected | Stage::Revoked
                )
                && (record.stage != Stage::Stopped || !record.deliveries.should_pause())
            {
                record.authorization = None;
                record.control = None;
                return record.save(path);
            }
        }
    })();
    preserve_terminal(&active.live, runtime, &socket_path);
    result
}

fn abandon_launch(live: &LiveSession, runtime: tempfile::TempDir, socket: &Path) {
    if live.commands.send(AdapterCommand::Stop).is_ok() {
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        while let Some(timeout) = deadline.checked_duration_since(Instant::now()) {
            match live.events.recv_timeout(timeout) {
                Ok(AdapterEvent::Stopped) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    preserve_terminal(live, runtime, socket);
}

fn reattach(record: &SessionRecord, source: Source) -> Result<LiveSession> {
    adapters::for_harness(record.agent.harness)?.recover(
        adapters::AttachSpec {
            agent: record.agent.clone(),
            source,
        },
        record.terminal.clone(),
        record.owner == Ownership::Managed,
    )
}

fn revoke(record: &mut SessionRecord, id: String, path: &Path) -> Result<SessionEvent> {
    record.stage = Stage::Revoked;
    record.authorization = None;
    record.command_outcomes.insert(id, RecordedOutcome::Revoked);
    if let Some(pending) = &mut record.pending {
        pending.stage = CommandStage::OutcomeUnknown;
    }
    record.pending_approval = None;
    record.deliveries = Deliveries::default();
    record.save(path)?;
    Ok(SessionEvent::Revoked)
}

fn preserve_terminal(live: &LiveSession, runtime: tempfile::TempDir, socket: &Path) {
    if live
        .terminal
        .as_ref()
        .is_some_and(|terminal| terminal.is_live())
    {
        // The detached terminal and App Server must outlive a failed controller.
        let _ = runtime.keep();
        let _ = fs::remove_file(socket);
    }
}

struct Worker {
    live: LiveSession,
    closing: bool,
    adapter_ended: bool,
    detach_pending: bool,
    owned_stop: Option<std::sync::mpsc::Receiver<Result<()>>>,
}

impl Worker {
    fn send_detach(&mut self) {
        if self.detach_pending
            && !matches!(
                self.live.commands.try_send(AdapterCommand::Disconnect),
                Err(std::sync::mpsc::TrySendError::Full(_))
            )
        {
            self.detach_pending = false;
        }
    }

    fn client(
        &mut self,
        stream: UnixStream,
        state: &StateDir,
        record: &mut SessionRecord,
        path: &Path,
    ) -> Result<()> {
        ProcessIdentity::peer(&stream)?;
        let mut stream = timed(stream)?;
        let request: Request = read_frame(&mut stream)?;
        if request.version != VERSION
            || request.context != record.context
            || request.binding != record.binding
            || record
                .control
                .as_ref()
                .is_none_or(|control| control.instance != request.instance)
            || record.authorization.as_deref() != Some(&request.authorization)
        {
            return write_frame(&mut stream, &Reply::Denied);
        }

        // Delivery and dispatch serialize with agent updates through the reply.
        // Recovery instead revalidates around its slow native operation.
        let guarded = matches!(
            request.action,
            RequestAction::Poll { .. }
                | RequestAction::Dispatch {
                    command: SessionCommand::Send { .. }
                        | SessionCommand::Interrupt { .. }
                        | SessionCommand::ApprovalDecision { .. }
                }
        );
        let _agent_lock = guarded.then(|| state.lock_agents()).transpose()?;
        let current = !guarded || state.agent_is_current(&record.agent);
        if !current && !matches!(request.action, RequestAction::Poll { .. }) {
            return write_frame(&mut stream, &Reply::Denied);
        }
        let reply = match request.action {
            RequestAction::Inspect => {
                if !self.live.is_operational()
                    || !matches!(record.stage, Stage::Ready | Stage::Stopping)
                {
                    Reply::Inactive {
                        instance: request.instance,
                        binding: request.binding,
                    }
                } else {
                    Reply::Ready {
                        instance: request.instance,
                        binding: request.binding,
                    }
                }
            }
            RequestAction::Recover => match self.recover_adapter(state, record, path, reattach) {
                Ok(()) => Reply::Ready {
                    instance: request.instance,
                    binding: request.binding,
                },
                Err(_) => Reply::Denied,
            },
            RequestAction::Dispatch { command } => match self.dispatch(command, record, path) {
                Ok(event) => Reply::Event { event },
                Err(_) => Reply::Denied,
            },
            RequestAction::Poll { ack } => match poll_record(record, path, ack, current) {
                Ok(events) => Reply::Events { events },
                Err(_) => Reply::Denied,
            },
        };
        write_frame(&mut stream, &reply)
    }

    fn recover_adapter(
        &mut self,
        state: &StateDir,
        record: &mut SessionRecord,
        path: &Path,
        reopen: impl FnOnce(&SessionRecord, Source) -> Result<LiveSession>,
    ) -> Result<()> {
        let uncertain = record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.stage == CommandStage::OutcomeUnknown);
        if record.deliveries.should_pause() {
            return Err(reconnect());
        }
        {
            let _agent_lock = state.lock_agents()?;
            if !state.agent_is_current(&record.agent) {
                return Err(reconnect());
            }
            if self.live.is_operational()
                && (record.stage == Stage::Stopping || (record.stage == Stage::Ready && !uncertain))
            {
                return Ok(());
            }
        }
        if !matches!(record.stage, Stage::Ready | Stage::ReconnectRequired) {
            return Err(reconnect());
        }
        let source = record.source.clone().ok_or_else(reconnect)?;
        let live = reopen(record, source)?;
        let _agent_lock = state.lock_agents()?;
        if !state.agent_is_current(&record.agent) || !live.is_operational() {
            return Err(reconnect());
        }
        self.settle_recovery(record, path)?;
        let mut next = record.clone();
        next.stage = Stage::Ready;
        next.reason = None;
        next.save(path)?;
        self.live = live;
        self.adapter_ended = false;
        self.closing = false;
        *record = next;
        Ok(())
    }

    fn settle_recovery(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        self.unknown(record, path)?;
        if record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.stage == CommandStage::OutcomeUnknown)
        {
            let pending = record.pending.take().expect("an uncertain turn");
            record
                .command_outcomes
                .insert(pending.id, RecordedOutcome::OutcomeUnknown);
            record.save(path)?;
        }
        Ok(())
    }

    fn dispatch(
        &mut self,
        command: SessionCommand,
        record: &mut SessionRecord,
        path: &Path,
    ) -> Result<SessionEvent> {
        require_id(command.id())?;
        if let Some(event) = record
            .deliveries
            .outcome(command.id())
            .or_else(|| recorded_event(record, command.id()))
        {
            return Ok(event);
        }
        if record.deliveries.should_pause()
            && matches!(
                command,
                SessionCommand::Send { .. }
                    | SessionCommand::Interrupt { .. }
                    | SessionCommand::ApprovalDecision { .. }
            )
        {
            return Ok(SessionEvent::DeliveryPaused);
        }
        match command {
            SessionCommand::Send { id, turn_id, text } => {
                require_id(&id)?;
                require_id(&turn_id)?;
                if record.stage != Stage::Ready || self.closing {
                    return Err(reconnect());
                }
                if text.trim().is_empty() || text.len() > MAX_LOCAL_TURN {
                    let event = SessionEvent::Rejected { id };
                    record.enqueue(path, event.clone())?;
                    return Ok(event);
                }
                if record.pending.is_some() {
                    record
                        .command_outcomes
                        .insert(id.clone(), RecordedOutcome::Busy);
                    record.save(path)?;
                    return Ok(SessionEvent::Busy { id });
                }
                let mut next = record.clone();
                next.preview = None;
                next.pending = Some(PendingCommand {
                    id: id.clone(),
                    turn_id,
                    stage: CommandStage::Sending,
                    harness_turn_id: None,
                });
                next.save(path)?;
                *record = next;
                if self
                    .live
                    .commands
                    .try_send(AdapterCommand::Send {
                        command_id: id.clone(),
                        text,
                    })
                    .is_err()
                {
                    self.unknown(record, path)?;
                    return Ok(SessionEvent::OutcomeUnknown { id });
                }
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::Interrupt { id, turn_id } => {
                if !self.live.interrupt {
                    record
                        .command_outcomes
                        .insert(id.clone(), RecordedOutcome::ContinueInTerminal);
                    record.save(path)?;
                    return Ok(SessionEvent::ContinueInTerminal { id });
                }
                require_id(&id)?;
                let turn = record
                    .pending
                    .as_ref()
                    .filter(|pending| {
                        pending.turn_id == turn_id && pending.stage == CommandStage::Accepted
                    })
                    .and_then(|pending| pending.harness_turn_id.clone())
                    .ok_or_else(reconnect)?;
                if self.closing {
                    return Err(reconnect());
                }
                record
                    .command_outcomes
                    .insert(id.clone(), RecordedOutcome::Accepted);
                record.save(path)?;
                if self
                    .live
                    .commands
                    .try_send(AdapterCommand::Interrupt { turn_id: turn })
                    .is_err()
                {
                    record
                        .command_outcomes
                        .insert(id.clone(), RecordedOutcome::OutcomeUnknown);
                    record.save(path)?;
                    return Ok(SessionEvent::OutcomeUnknown { id });
                }
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::ApprovalDecision {
                id,
                turn_id,
                request_id,
                request_fingerprint,
                decision,
            } => {
                if !self.live.approvals {
                    record
                        .command_outcomes
                        .insert(id.clone(), RecordedOutcome::ContinueInTerminal);
                    record.save(path)?;
                    return Ok(SessionEvent::ContinueInTerminal { id });
                }
                let now = unix_now()?;
                if self.closing || record.stage != Stage::Ready {
                    return Err(reconnect());
                }
                let harness_turn = record
                    .pending
                    .as_ref()
                    .filter(|pending| {
                        pending.stage == CommandStage::Accepted && pending.turn_id == turn_id
                    })
                    .and_then(|pending| pending.harness_turn_id.clone())
                    .ok_or_else(reconnect)?;
                let waiting = record
                    .pending_approval
                    .as_mut()
                    .filter(|waiting| {
                        waiting.revision == record.binding.revision
                            && waiting.turn_id == turn_id
                            && waiting.request_id == request_id
                            && waiting.request_fingerprint == request_fingerprint
                            && waiting.expires_at > now
                            && waiting.decision_id.is_none()
                    })
                    .ok_or_else(reconnect)?;
                waiting.decision_id = Some(id.clone());
                record
                    .command_outcomes
                    .insert(id.clone(), RecordedOutcome::Accepted);
                record.save(path)?;
                if self
                    .live
                    .commands
                    .try_send(AdapterCommand::Answer {
                        turn_id: harness_turn,
                        request_id,
                        decision,
                    })
                    .is_err()
                {
                    self.lose_approval(record, path)?;
                    return Ok(SessionEvent::OutcomeUnknown { id });
                }
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::Stop { id } if record.owner == Ownership::Managed => {
                if self.closing {
                    return Err(reconnect());
                }
                let terminal = record.terminal.clone().ok_or_else(reconnect)?;
                let source = record.source.clone().ok_or_else(reconnect)?;
                let harness = record.agent.harness;
                let mut next = record.clone();
                next.stage = Stage::Stopping;
                next.reason = None;
                next.stop_command_id = Some(id.clone());
                next.command_outcomes
                    .insert(id.clone(), RecordedOutcome::Accepted);
                next.save(path)?;
                *record = next;
                self.closing = true;
                // Owned process exit must proceed even when the adapter's data
                // sender is blocked by delivery backpressure.
                let (finished, progress) = std::sync::mpsc::channel();
                self.owned_stop = Some(progress);
                thread::spawn(move || {
                    let _ = finished.send(
                        adapters::for_harness(harness)
                            .and_then(|adapter| adapter.stop_owned(&source, &terminal)),
                    );
                });
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::Disconnect { id } if record.owner == Ownership::External => {
                require_id(&id)?;
                let mut next = record.clone();
                next.stage = Stage::Disconnected;
                next.authorization = None;
                next.pending_approval = None;
                next.deliveries = Deliveries::default();
                next.command_outcomes
                    .insert(id, RecordedOutcome::Disconnected);
                if let Some(pending) = &mut next.pending {
                    pending.stage = CommandStage::OutcomeUnknown;
                }
                next.save(path)?;
                *record = next;
                self.closing = true;
                self.detach_pending = true;
                self.send_detach();
                Ok(SessionEvent::Disconnected)
            }
            SessionCommand::Revoke { id } => {
                let event = revoke(record, id, path)?;
                self.closing = true;
                self.detach_pending = true;
                self.send_detach();
                Ok(event)
            }
            _ => Err(reconnect()),
        }
    }

    fn unknown(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        record.preview = None;
        self.lose_approval(record, path)?;
        if let Some(pending) = &mut record.pending
            && !matches!(
                record.deliveries.outcome(&pending.id),
                Some(
                    SessionEvent::Completed { .. }
                        | SessionEvent::Busy { .. }
                        | SessionEvent::Rejected { .. }
                )
            )
            && !matches!(
                record.command_outcomes.get(&pending.id),
                Some(RecordedOutcome::OutcomeUnknown)
            )
        {
            pending.stage = CommandStage::OutcomeUnknown;
            let id = pending.id.clone();
            record
                .command_outcomes
                .insert(id.clone(), RecordedOutcome::OutcomeUnknown);
            record.enqueue(path, SessionEvent::OutcomeUnknown { id })?;
        }
        Ok(())
    }

    fn lose_approval(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        if let Some(request) = record.pending_approval.take() {
            resolve_approval(record, path, request, ApprovalOutcome::OutcomeUnknown)?;
        }
        Ok(())
    }

    fn observe_owned_stop(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        let Some(progress) = &self.owned_stop else {
            return Ok(());
        };
        let result = match progress.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return Ok(()),
            Err(TryRecvError::Disconnected) => {
                Err(Error::local("Could not verify owned process exit."))
            }
        };
        self.owned_stop = None;
        self.finish_owned_stop(record, path, result)
    }

    fn finish_owned_stop(
        &mut self,
        record: &mut SessionRecord,
        path: &Path,
        result: Result<()>,
    ) -> Result<()> {
        if record.stage != Stage::Stopping {
            return Ok(());
        }
        let operation = record.stop_command_id.take().ok_or_else(reconnect)?;
        match result {
            Ok(()) => {
                record.stage = Stage::Stopped;
                record.reason = None;
                record
                    .command_outcomes
                    .insert(operation, RecordedOutcome::Stopped);
                record.enqueue(path, SessionEvent::Stopped)?;
                self.detach_pending = true;
            }
            Err(error) => {
                let reason = error.message().to_owned();
                record.stage = Stage::ReconnectRequired;
                record.reason = Some(reason.clone());
                record.command_outcomes.insert(
                    operation,
                    RecordedOutcome::StopFailed {
                        reason: reason.clone(),
                    },
                );
                self.closing = false;
                if record.deliveries.has_room_before_stop_receipt() {
                    record.enqueue(path, SessionEvent::StopFailed { reason })?;
                } else {
                    // The exact failure remains replayable by operation ID.
                    record.save(path)?;
                }
            }
        }
        Ok(())
    }

    fn drain(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        self.observe_owned_stop(record, path)?;
        if self.adapter_ended {
            if record.stage == Stage::Stopped && !record.deliveries.should_pause() {
                self.unknown(record, path)?;
            }
            return Ok(());
        }
        loop {
            if record.deliveries.should_pause() {
                if !self.live.is_operational() && record.stage == Stage::Ready {
                    record.stage = Stage::ReconnectRequired;
                    record.reason = Some("The local adapter channel has closed.".into());
                    if record.deliveries.has_room_before_stop_receipt() {
                        record.enqueue(path, SessionEvent::ReconnectRequired)?;
                    } else {
                        record.save(path)?;
                    }
                }
                if !record.deliveries.has_pause_notice()
                    && record.deliveries.has_room_before_stop_receipt()
                {
                    record.enqueue(path, SessionEvent::DeliveryPaused)?;
                }
                return Ok(());
            }
            match self.live.events.try_recv() {
                Ok(_) if matches!(record.stage, Stage::Disconnected | Stage::Revoked) => continue,
                Ok(AdapterEvent::Started { turn_id }) => {
                    if let Some(pending) = record
                        .pending
                        .as_mut()
                        .filter(|pending| pending.stage == CommandStage::Sending)
                    {
                        pending.stage = CommandStage::Accepted;
                        pending.harness_turn_id = Some(turn_id.clone());
                        let id = pending.id.clone();
                        let remote_turn = pending.turn_id.clone();
                        record.enqueue(
                            path,
                            SessionEvent::Started {
                                id,
                                turn_id: remote_turn,
                                harness_turn_id: turn_id,
                            },
                        )?;
                    }
                }
                Ok(AdapterEvent::Preview {
                    turn_id,
                    text,
                    local_command,
                }) => {
                    if record.stage == Stage::Ready
                        && let Some(pending) = record.pending.as_ref().filter(|pending| {
                            pending.stage == CommandStage::Accepted
                                && pending.harness_turn_id.as_deref() == Some(&turn_id)
                        })
                    {
                        if record.preview.as_ref().is_some_and(|previous| {
                            previous.text == text && previous.local_command == local_command
                        }) {
                            continue;
                        }
                        let index = record
                            .preview
                            .as_ref()
                            .map_or(0, |previous| previous.index + 1);
                        record.preview = Some(TurnPreview {
                            turn_id: pending.turn_id.clone(),
                            index,
                            text,
                            local_command,
                        });
                        record.save(path)?;
                    }
                }
                Ok(AdapterEvent::Finished {
                    turn_id,
                    text,
                    status,
                    local_command,
                }) => {
                    if let Some(pending) = record.pending.as_ref().filter(|pending| {
                        pending.harness_turn_id.as_deref() == Some(&turn_id)
                            && pending.stage == CommandStage::Accepted
                    }) {
                        record.preview = None;
                        record.enqueue(
                            path,
                            SessionEvent::Completed {
                                id: pending.id.clone(),
                                turn_id: pending.turn_id.clone(),
                                harness_turn_id: turn_id,
                                text,
                                status,
                                local_command,
                            },
                        )?;
                    }
                }
                Ok(AdapterEvent::Busy) => {
                    if let Some(pending) = &record.pending {
                        record.enqueue(
                            path,
                            SessionEvent::Busy {
                                id: pending.id.clone(),
                            },
                        )?;
                    }
                }
                Ok(AdapterEvent::Rejected) => {
                    if let Some(pending) = record
                        .pending
                        .as_ref()
                        .filter(|pending| pending.stage == CommandStage::Sending)
                    {
                        record.enqueue(
                            path,
                            SessionEvent::Rejected {
                                id: pending.id.clone(),
                            },
                        )?;
                    }
                }
                Ok(AdapterEvent::ApprovalRequested { turn_id, prompt }) => {
                    if record.stage == Stage::Ready
                        && record.pending_approval.is_none()
                        && let Some(pending) = record.pending.as_ref().filter(|pending| {
                            pending.stage == CommandStage::Accepted
                                && pending.harness_turn_id.as_ref() == Some(&turn_id)
                        })
                    {
                        let turn_id = pending.turn_id.clone();
                        record.pending_approval = Some(PendingApproval {
                            request_id: prompt.request_id.clone(),
                            request_fingerprint: prompt.request_fingerprint.clone(),
                            turn_id: turn_id.clone(),
                            revision: record.binding.revision,
                            expires_at: prompt.expires_at,
                            decision_id: None,
                        });
                        record
                            .enqueue(path, SessionEvent::ApprovalRequested { turn_id, prompt })?;
                    }
                }
                Ok(AdapterEvent::ApprovalResolved {
                    turn_id,
                    request_id,
                    request_fingerprint,
                    status,
                }) => {
                    if let Some(waiting) = record.pending_approval.as_ref()
                        && waiting.request_id == request_id
                        && waiting.request_fingerprint == request_fingerprint
                        && record.pending.as_ref().is_some_and(|pending| {
                            pending.turn_id == waiting.turn_id
                                && pending.harness_turn_id.as_ref() == Some(&turn_id)
                        })
                    {
                        let waiting = record
                            .pending_approval
                            .take()
                            .expect("the matching tool approval");
                        resolve_approval(record, path, waiting, status)?;
                    }
                }
                Ok(AdapterEvent::OutcomeUnknown) => self.unknown(record, path)?,
                Ok(AdapterEvent::ReconnectRequired { reason }) => {
                    if matches!(record.stage, Stage::Stopping | Stage::Stopped) {
                        continue;
                    }
                    if reason.is_some() {
                        record.reason = reason;
                    }
                    let previous = record.stage;
                    record.stage = Stage::ReconnectRequired;
                    if previous != Stage::ReconnectRequired {
                        self.unknown(record, path)?;
                        record.enqueue(path, SessionEvent::ReconnectRequired)?;
                    } else {
                        record.save(path)?;
                    }
                }
                Ok(AdapterEvent::StopFailed { reason }) => {
                    self.finish_owned_stop(record, path, Err(Error::local(reason)))?;
                }
                Ok(AdapterEvent::Stopped) => {
                    self.finish_owned_stop(record, path, Ok(()))?;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if record.stage == Stage::Ready {
                        self.unknown(record, path)?;
                        record.stage = Stage::ReconnectRequired;
                        record
                            .reason
                            .get_or_insert_with(|| "The local adapter channel has closed.".into());
                        self.closing = false;
                        record.enqueue(path, SessionEvent::ReconnectRequired)?;
                    } else if record.stage == Stage::Stopped {
                        self.unknown(record, path)?;
                    }
                    self.adapter_ended = true;
                    break;
                }
            }
        }
        Ok(())
    }
}

fn poll_record(
    record: &mut SessionRecord,
    path: &Path,
    ack: u64,
    current: bool,
) -> Result<Vec<Delivery>> {
    if !current && ack == 0 {
        return Err(reconnect());
    }
    record.acknowledge(path, ack)?;
    if current {
        record.offer_deliveries(path)
    } else {
        Ok(Vec::new())
    }
}

fn resolve_approval(
    record: &mut SessionRecord,
    path: &Path,
    waiting: PendingApproval,
    status: ApprovalOutcome,
) -> Result<()> {
    if let Some(id) = waiting.decision_id {
        record.command_outcomes.insert(
            id,
            RecordedOutcome::ApprovalResolved {
                turn_id: waiting.turn_id.clone(),
                request_id: waiting.request_id.clone(),
                request_fingerprint: waiting.request_fingerprint.clone(),
                status,
            },
        );
    }
    record.enqueue(
        path,
        SessionEvent::ApprovalResolved {
            turn_id: waiting.turn_id,
            request_id: waiting.request_id,
            request_fingerprint: waiting.request_fingerprint,
            status,
        },
    )
}

fn require_id(id: &str) -> Result<()> {
    if !journal::valid_id(id) {
        return Err(Error::usage("Provide a valid local identifier."));
    }
    Ok(())
}

fn timed(stream: UnixStream) -> Result<UnixStream> {
    // On macOS accept inherits the listener's nonblocking flag.
    stream.set_nonblocking(false).map_err(|_| reconnect())?;
    stream
        .set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|_| reconnect())?;
    stream
        .set_write_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|_| reconnect())?;
    Ok(stream)
}

fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut bytes = Vec::new();
    BufReader::new(stream.take(MAX_CONTROL_FRAME + 1))
        .read_until(b'\n', &mut bytes)
        .map_err(|_| reconnect())?;
    if bytes.len() as u64 > MAX_CONTROL_FRAME || bytes.last() != Some(&b'\n') {
        return Err(reconnect());
    }
    serde_json::from_slice(&bytes).map_err(|_| reconnect())
}

fn write_frame(stream: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| reconnect())?;
    if bytes.len() as u64 >= MAX_CONTROL_FRAME {
        return Err(reconnect());
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).map_err(|_| reconnect())
}

fn claim_source(agent: &AgentConfig, source: &Source) -> Result<File> {
    let root = Path::new("/tmp")
        .canonicalize()
        .map_err(|_| reconnect())?
        .join(format!("irich-sources-{}", owner_uid()));
    journal::private_dir(&root)?;
    let identity = match agent.harness {
        super::config::Harness::Codex => serde_json::to_vec(&(
            agent.harness,
            &source.socket.path,
            &source.process,
            &source.thread_id,
        )),
        super::config::Harness::ClaudeCode => {
            serde_json::to_vec(&(agent.harness, &agent.claude_home, &source.thread_id))
        }
    }
    .map_err(|_| reconnect())?;
    let key = format!("{:x}", Sha256::digest(identity));
    journal::try_lock(&root.join(format!("{key}.lock"))).map_err(|_| {
        Error::new(
            6,
            "session_busy",
            "Another local session already holds this conversation.",
        )
    })
}

fn reconnect() -> Error {
    Error::new(
        6,
        "reconnect_required",
        "The local session could not be verified.",
    )
}

fn offer_unavailable() -> Error {
    Error::new(
        5,
        "offer_unavailable",
        "The local offer is unavailable. Verify and share the conversation again.",
    )
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::local("The local clock is unavailable."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_connection_waits_for_its_frame() {
        let runtime = adapters::runtime_dir().unwrap();
        let path = runtime.path().join("test.sock");
        let listen = UnixListener::bind(&path).unwrap();
        listen.set_nonblocking(true).unwrap();
        let mut writer = UnixStream::connect(&path).unwrap();
        let (reader, _) = listen.accept().unwrap();
        let send = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            write_frame(&mut writer, &"control frame").unwrap();
        });
        let received = read_frame::<String>(&mut timed(reader).unwrap());
        send.join().unwrap();
        assert_eq!(received.unwrap(), "control frame");
    }
    fn starting_session() -> (tempfile::TempDir, StateDir, SessionRecord) {
        use super::super::config::{Harness, ProfileMode};
        let runtime = adapters::runtime_dir().unwrap();
        let base = runtime.path().join("bridge");
        journal::private_dir(&base).unwrap();
        let root = base.join("fixture");
        journal::private_dir(&root).unwrap();
        let state = StateDir {
            root,
            context: JournalContext {
                origin: "https://i.rich".into(),
                profile: "fixture".into(),
            },
        };
        let agent = AgentConfig {
            id: journal::random_id().unwrap(),
            alias: "fixture".into(),
            name: "Fixture".into(),
            workspace: runtime.path().to_owned(),
            workspace_alias: "Workspace".into(),
            mode: ProfileMode::Custom,
            harness: Harness::Codex,
            binary: PathBuf::from("/bin/sleep"),
            model: None,
            codex_home: None,
            claude_home: None,
            claude_development_channel: false,
            claude_channel_plugin: None,
            revision: 1,
        };
        journal::save(&state.root.join("agents.json"), &vec![&agent]).unwrap();
        let record = SessionRecord {
            version: VERSION,
            context: state.context.clone(),
            binding: local_binding(&agent).unwrap(),
            owner: Ownership::Managed,
            agent,
            attachment: None,
            offer_id: None,
            resume_thread: None,
            stage: Stage::Starting,
            starting_worker: None,
            control: None,
            authorization: Some(journal::random_token::<32>().unwrap()),
            source: None,
            terminal: None,
            last_confirmed_position: 0,
            last_emitted_position: 0,
            last_offered_position: 0,
            deliveries: Deliveries::default(),
            local_path: None,
            pending: None,
            preview: None,
            pending_approval: None,
            stop_command_id: None,
            completed_command_ids: Vec::new(),
            command_outcomes: Default::default(),
            reason: None,
        };
        (runtime, state, record)
    }

    #[test]
    fn timed_out_launch_returns_the_existing_binding_and_does_not_spawn_again() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let mut child =
            spawn_worker(Command::new("/bin/sleep").arg("20"), &path, &mut record).unwrap();
        let started = wait_for_launch(&path, &mut child, Instant::now()).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        let binding = &record.binding;
        assert_eq!(started.stage, Stage::Starting);
        assert_eq!(&started.binding, binding);
        let same = state.start(record.agent.clone(), binding.clone()).unwrap();
        assert_eq!(same.stage, Stage::Starting);
        assert_eq!(same.binding, *binding);

        record.owner = Ownership::External;
        let issued_offer = journal::random_id().unwrap();
        record.offer_id = Some(issued_offer.clone());
        record.save(&path).unwrap();
        // The offer file has already been retired. Only its original binding can recover it.
        let same = state
            .consume_offer(&issued_offer, Some(binding.clone()))
            .unwrap();
        assert_eq!(same.binding, *binding);
        let another_offer = journal::random_id().unwrap();
        assert!(
            state
                .consume_offer(&another_offer, Some(binding.clone()))
                .is_err()
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn failed_worker_spawn_never_replays_as_starting() {
        let (runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let mut command = Command::new(runtime.path().join("missing-worker"));
        assert!(spawn_worker(&mut command, &path, &mut record).is_err());
        let persisted = SessionRecord::load(&path).unwrap();
        assert_eq!(persisted.stage, Stage::ReconnectRequired);
        assert_eq!(
            persisted.reason.as_deref(),
            Some("Could not start the local session worker.")
        );
        assert!(persisted.authorization.is_none());
        let replay = state
            .start(record.agent.clone(), record.binding.clone())
            .unwrap();
        assert_eq!(replay.binding, record.binding);
        assert_eq!(replay.stage, Stage::ReconnectRequired);
        assert!(replay.authorization.is_none());
        assert_eq!(
            state.session_records().unwrap()[0].stage,
            Stage::ReconnectRequired
        );
    }

    #[test]
    fn a_later_observer_detects_worker_exit_after_the_launch_wait() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let mut child =
            spawn_worker(Command::new("/bin/sleep").arg("20"), &path, &mut record).unwrap();
        let initial = wait_for_launch(&path, &mut child, Instant::now()).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(initial.stage, Stage::Starting);
        // No launcher or reaper has touched the journal since the initial deadline.
        assert_eq!(SessionRecord::load(&path).unwrap().stage, Stage::Starting);
        let later = state.session_records().unwrap().remove(0);
        assert_eq!(later.binding, initial.binding);
        assert_eq!(later.stage, Stage::ReconnectRequired);
        assert!(later.authorization.is_none());
        assert_eq!(
            SessionRecord::load(&path).unwrap().stage,
            Stage::ReconnectRequired
        );
        let replay = state.start(record.agent, record.binding).unwrap();
        assert_eq!(replay.stage, Stage::ReconnectRequired);
    }

    #[test]
    fn paused_spool_keeps_stop_and_retry_operational() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let directory = path.parent().unwrap();
        let screen = directory.join("screen-fixture");
        let blocked = directory.join("blocked");
        fs::write(&blocked, "").unwrap();
        fs::write(
            &screen,
            "#!/bin/sh\n[ ! -f \"$SCREENDIR/blocked\" ] || exit 1\nkill -TERM \"${2%%.*}\"\n",
        )
        .unwrap();
        fs::set_permissions(&screen, fs::Permissions::from_mode(0o700)).unwrap();

        let mut app = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let mut tui = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let app_process = ProcessIdentity::read(app.id()).unwrap();
        let terminal_process = ProcessIdentity::read(tui.id()).unwrap();
        let endpoint = directory.join(format!("{}.fixture", tui.id()));
        let _listener = UnixListener::bind(&endpoint).unwrap();
        let metadata = fs::symlink_metadata(&endpoint).unwrap();
        use std::os::unix::fs::MetadataExt;
        let terminal: super::super::terminal::TerminalTarget = serde_json::from_value(serde_json::json!({
            "binary": screen, "socket_dir": directory, "name": "fixture", "process": terminal_process,
            "device": metadata.dev(), "inode": metadata.ino(),
        })).unwrap();
        let source = Source {
            thread_id: "fixture-thread".into(),
            socket: SocketIdentity::read(&endpoint).unwrap(),
            process: app_process,
            profile: None,
            tools: None,
        };
        record.source = Some(source.clone());
        record.terminal = Some(terminal.clone());
        record.stage = Stage::Ready;
        let (commands, receive_commands) = std::sync::mpsc::sync_channel(1);
        // Keep a pending adapter event in a full native event channel.
        let (send_event, events) = std::sync::mpsc::sync_channel(1);
        send_event
            .send(AdapterEvent::ReconnectRequired { reason: None })
            .unwrap();
        let (_native_link, operational) = std::sync::mpsc::channel();
        let mut worker = Worker {
            live: LiveSession {
                source,
                terminal: Some(terminal),
                interrupt: true,
                approvals: true,
                commands,
                events,
                operational,
            },
            closing: false,
            adapter_ended: false,
            detach_pending: false,
            owned_stop: None,
        };

        while record.deliveries.has_room_before_stop_receipt() {
            record
                .enqueue(
                    &path,
                    SessionEvent::Busy {
                        id: journal::random_id().unwrap(),
                    },
                )
                .unwrap();
        }
        let backlog = record.offer_deliveries(&path).unwrap();
        let first = SessionCommand::Stop {
            id: journal::random_id().unwrap(),
        };
        assert!(matches!(
            worker.dispatch(first.clone(), &mut record, &path).unwrap(),
            SessionEvent::Accepted { .. }
        ));
        wait_for_stop_resolution(&mut worker, &mut record, &path);
        assert_eq!(record.stage, Stage::ReconnectRequired);
        assert!(terminal_process.is_live());
        assert!(matches!(
            worker.dispatch(first, &mut record, &path).unwrap(),
            SessionEvent::StopFailed { .. }
        ));

        fs::remove_file(blocked).unwrap();
        let stop = SessionCommand::Stop {
            id: journal::random_id().unwrap(),
        };
        worker.dispatch(stop.clone(), &mut record, &path).unwrap();
        wait_for_stop_resolution(&mut worker, &mut record, &path);
        assert_eq!(record.stage, Stage::Stopped);
        assert!(!terminal_process.is_live());
        assert!(matches!(
            receive_commands.try_recv(),
            Err(TryRecvError::Empty)
        ));
        let spooled = record.offer_deliveries(&path).unwrap();
        assert_eq!(
            spooled
                .iter()
                .take(backlog.len())
                .map(|event| event.position)
                .collect::<Vec<_>>(),
            backlog
                .iter()
                .map(|event| event.position)
                .collect::<Vec<_>>()
        );
        assert!(
            !spooled
                .iter()
                .any(|delivery| matches!(delivery.event, SessionEvent::StopFailed { .. }))
        );
        assert!(
            spooled
                .iter()
                .all(|delivery| !matches!(delivery.event, SessionEvent::DeliveryPaused))
        );
        assert!(matches!(
            spooled.last().unwrap().event,
            SessionEvent::Stopped
        ));

        // Simulate worker retirement after the data is drained.
        record.control = None;
        record.authorization = None;
        record.save(&path).unwrap();
        let mut host = state.recover_host(&record.binding.session_id).unwrap();
        let events = host.poll_deliveries(Duration::ZERO).unwrap();
        assert!(matches!(
            events.last().unwrap().event,
            SessionEvent::Stopped
        ));
        assert!(matches!(
            host.dispatch(stop).unwrap(),
            SessionEvent::Stopped
        ));
        host.acknowledge(events.last().unwrap().position).unwrap();
        assert!(host.poll_deliveries(Duration::ZERO).unwrap().is_empty());
        let _ = app.wait();
        let _ = tui.wait();
    }

    fn wait_for_stop_resolution(worker: &mut Worker, record: &mut SessionRecord, path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while record.stage == Stage::Stopping {
            assert!(
                Instant::now() < deadline,
                "Stop depended on draining the backlog"
            );
            worker.drain(record, path).unwrap();
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn offline_approvals_pause_without_dropping_the_attributed_reply() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let socket = path.with_file_name("fixture.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let (commands, receive_commands) = std::sync::mpsc::sync_channel(1);
        let (send_events, events) = std::sync::mpsc::sync_channel(1);
        let (native_link, operational) = std::sync::mpsc::channel();
        let mut worker = Worker {
            live: LiveSession {
                source: Source {
                    thread_id: "fixture-thread".into(),
                    socket: SocketIdentity::read(&socket).unwrap(),
                    process: ProcessIdentity::read(std::process::id()).unwrap(),
                    profile: None,
                    tools: None,
                },
                terminal: None,
                interrupt: true,
                approvals: true,
                commands,
                events,
                operational,
            },
            closing: false,
            adapter_ended: false,
            detach_pending: false,
            owned_stop: None,
        };
        record.stage = Stage::Ready;
        let turn_id = journal::random_id().unwrap();
        let id = journal::random_id().unwrap();
        record.pending = Some(PendingCommand {
            id: id.clone(),
            turn_id: turn_id.clone(),
            stage: CommandStage::Accepted,
            harness_turn_id: Some("attributed-turn".into()),
        });
        // The terminal can answer several prompts while the relay is offline.
        while !record.deliveries.should_pause() {
            record
                .enqueue(
                    &path,
                    SessionEvent::ApprovalResolved {
                        turn_id: turn_id.clone(),
                        request_id: journal::random_id().unwrap(),
                        request_fingerprint: "fixture-fingerprint".into(),
                        status: ApprovalOutcome::Allowed,
                    },
                )
                .unwrap();
        }
        let last_approval_position = record.last_emitted_position;
        send_events
            .send(AdapterEvent::Finished {
                turn_id: "attributed-turn".into(),
                text: "attributed i.rich reply awaiting receipt".into(),
                status: TurnStatus::Completed,
                local_command: None,
            })
            .unwrap();

        worker.drain(&mut record, &path).unwrap();
        assert!(!worker.adapter_ended);
        assert!(matches!(
            worker
                .dispatch(
                    SessionCommand::Send {
                        id: journal::random_id().unwrap(),
                        turn_id: journal::random_id().unwrap(),
                        text: "must not run while paused".into(),
                    },
                    &mut record,
                    &path
                )
                .unwrap(),
            SessionEvent::DeliveryPaused
        ));
        assert!(matches!(
            receive_commands.try_recv(),
            Err(TryRecvError::Empty)
        ));
        let disk = SessionRecord::load(&path)
            .unwrap()
            .deliveries
            .batch()
            .unwrap();
        assert!(matches!(
            disk.last().unwrap().event,
            SessionEvent::DeliveryPaused
        ));
        assert_eq!(
            disk.iter()
                .filter(|entry| matches!(entry.event, SessionEvent::ApprovalResolved { .. }))
                .count() as u64,
            last_approval_position
        );

        drop(native_link);
        worker.drain(&mut record, &path).unwrap();
        assert_eq!(record.stage, Stage::ReconnectRequired);
        assert!(
            worker
                .recover_adapter(&state, &mut record, &path, |_, _| {
                    panic!("paused recovery must not touch the native source")
                })
                .is_err()
        );

        let offered = record.offer_deliveries(&path).unwrap();
        assert!(matches!(
            offered.last().unwrap().event,
            SessionEvent::ReconnectRequired
        ));
        record
            .acknowledge(&path, offered.last().unwrap().position)
            .unwrap();
        worker.drain(&mut record, &path).unwrap();
        let disk = SessionRecord::load(&path)
            .unwrap()
            .deliveries
            .batch()
            .unwrap();
        assert_eq!(disk.len(), 1);
        assert!(
            matches!(&disk[0].event, SessionEvent::Completed { id: command, text, .. }
            if command == &id && text == "attributed i.rich reply awaiting receipt")
        );
        assert!(disk[0].position > last_approval_position);
    }
    #[test]
    fn stale_revision_only_acknowledges_previously_offered_positions() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        record
            .enqueue(&path, SessionEvent::ReconnectRequired)
            .unwrap();
        let issued = poll_record(&mut record, &path, 0, true).unwrap()[0].position;
        record.enqueue(&path, SessionEvent::DeliveryPaused).unwrap();
        let unissued = record.last_emitted_position;
        assert!(poll_record(&mut record, &path, 0, false).is_err());
        assert!(poll_record(&mut record, &path, unissued, false).is_err());
        assert!(
            poll_record(&mut record, &path, issued, false)
                .unwrap()
                .is_empty()
        );
        assert!(
            poll_record(&mut record, &path, issued, false)
                .unwrap()
                .is_empty()
        );
        let saved = SessionRecord::load(&path).unwrap();
        assert_eq!(saved.last_confirmed_position, issued);
        assert_eq!(saved.deliveries.batch().unwrap()[0].position, unissued);
    }

    #[test]
    fn recovery_rechecks_the_revision_after_native_reattach() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let socket = path.with_file_name("fixture.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let source = Source {
            thread_id: "fixture-thread".into(),
            socket: SocketIdentity::read(&socket).unwrap(),
            process: ProcessIdentity::read(std::process::id()).unwrap(),
            profile: None,
            tools: None,
        };
        let (prior_link, prior) = test_adapter(source.clone());
        let (_next_link, next) = test_adapter(source.clone());
        let mut worker = Worker {
            live: prior,
            closing: false,
            adapter_ended: false,
            detach_pending: false,
            owned_stop: None,
        };
        drop(prior_link);
        record.source = Some(source);
        record.stage = Stage::ReconnectRequired;
        record.save(&path).unwrap();

        let result = worker.recover_adapter(&state, &mut record, &path, |_, _| {
            // A sibling test can fork before the lock is dropped and inherit it until exec.
            // Bound the wait so a lock held across reattach still fails this test.
            let lock_state = state.clone();
            let (acquired, wait) = std::sync::mpsc::sync_channel(1);
            let probe = thread::spawn(move || {
                let _ = acquired.send(lock_state.lock_agents());
            });
            let _lock = wait
                .recv_timeout(Duration::from_secs(1))
                .expect("native reattach must release the profile agent lock")
                .expect("the profile agent lock must be usable");
            probe.join().unwrap();
            let mut edited = state.agent("fixture").unwrap();
            edited.revision += 1;
            journal::save(&state.root.join("agents.json"), &vec![edited]).unwrap();
            Ok(next)
        });
        assert!(result.is_err());
        assert!(!worker.live.is_operational());
        assert_eq!(
            SessionRecord::load(&path).unwrap().stage,
            Stage::ReconnectRequired
        );
    }

    fn test_adapter(source: Source) -> (std::sync::mpsc::Sender<()>, LiveSession) {
        let (commands, _) = std::sync::mpsc::sync_channel(1);
        let (_, events) = std::sync::mpsc::sync_channel(1);
        let (native_link, operational) = std::sync::mpsc::channel();
        (
            native_link,
            LiveSession {
                source,
                terminal: None,
                interrupt: true,
                approvals: true,
                commands,
                events,
                operational,
            },
        )
    }
}
