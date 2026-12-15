use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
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
    adapters::{self, AdapterCommand, AdapterEvent, LaunchSpec, LiveSession, Source, TurnStatus},
    config::{AgentConfig, StateDir},
    journal::{
        self, Binding, CommandStage, ControlIdentity, JournalContext, Offer, Ownership,
        PendingCommand, SessionRecord, Stage, VERSION,
    },
    terminal::{ProcessIdentity, SocketIdentity, owner_uid},
};

const MAX_CONTROL_FRAME: u64 = 2 * 1024 * 1024;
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
    },
    Busy {
        id: String,
    },
    OutcomeUnknown {
        id: String,
    },
    ReconnectRequired,
    StopFailed {
        reason: String,
    },
    Stopped,
    Disconnected,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Delivery {
    pub position: u64,
    pub event: SessionEvent,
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
    Dispatch { command: SessionCommand },
    Poll { ack: u64 },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    Ready { instance: String, binding: Binding },
    Event { event: SessionEvent },
    Events { events: Vec<Delivery> },
    Denied,
}

pub struct SessionHost {
    pub record: SessionRecord,
}

impl SessionHost {
    pub fn recover(record: SessionRecord) -> Result<Self> {
        if !matches!(
            record.stage,
            Stage::Ready | Stage::Stopping | Stage::ReconnectRequired
        ) || record.version != VERSION
        {
            return Err(reconnect());
        }
        let host = Self { record };
        match host.request(RequestAction::Inspect)? {
            Reply::Ready { instance, binding }
                if instance == host.control()?.instance && binding == host.record.binding =>
            {
                Ok(host)
            }
            _ => Err(reconnect()),
        }
    }

    pub fn dispatch(&self, command: SessionCommand) -> Result<SessionEvent> {
        match self.request(RequestAction::Dispatch { command })? {
            Reply::Event { event } => Ok(event),
            _ => Err(Error::new(
                6,
                "local_command_rejected",
                "The session rejected the local command.",
            )),
        }
    }

    fn control(&self) -> Result<&ControlIdentity> {
        self.record.control.as_ref().ok_or_else(reconnect)
    }

    fn request(&self, action: RequestAction) -> Result<Reply> {
        let control = self.control()?;
        let (stream, _) = control.socket.connect(Some(&control.process))?;
        let mut stream = timed(stream)?;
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
    pub fn share(&self, agent: &AgentConfig, path: &Path, thread: &str) -> Result<Offer> {
        let source = adapters::for_harness(agent.harness)?.verify_source(agent, path, thread)?;
        let folder = self.root.join("offers");
        journal::private_dir(&folder)?;
        let offer = Offer {
            id: journal::random_id()?,
            context: self.context.clone(),
            agent_id: agent.id.clone(),
            profile_revision: agent.revision,
            expires_at: unix_now()? + OFFER_TTL,
            source,
        };
        journal::save(&folder.join(format!("{}.json", offer.id)), &offer)?;
        Ok(offer)
    }

    pub fn start(&self, agent: AgentConfig, binding: Binding) -> Result<SessionRecord> {
        self.launch(agent, binding, None)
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
        if offer.id != offer_id || offer.context != self.context || offer.expires_at <= unix_now()?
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
        let record = self.launch(agent, binding, Some((offer.id, offer.source)))?;
        fs::remove_file(path).map_err(|_| Error::local("Could not retire the local offer."))?;
        Ok(record)
    }

    fn launch(
        &self,
        agent: AgentConfig,
        binding: Binding,
        offer: Option<(String, adapters::AttachSpec)>,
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
        let _lock = journal::lock(&dir.join("launch.lock"))?;
        if path.exists() {
            let record = self.record(&binding.session_id)?;
            let offer_id = offer.as_ref().map(|(id, _)| id.as_str());
            return existing_launch(record, &binding, offer_id);
        }
        let (offer_id, attachment) = match offer {
            Some((id, attachment)) => (Some(id), Some(attachment)),
            None => (None, None),
        };
        let record = SessionRecord {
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
            stage: Stage::Starting,
            control: None,
            authorization: Some(journal::random_token::<32>()?),
            source: None,
            terminal: None,
            last_confirmed_position: 0,
            pending: None,
            pending_approval: None,
            completed_command_ids: Vec::new(),
            reason: None,
        };
        record.save(&path)?;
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
        let mut child = command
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
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::local("Could not start the local session worker."))?;
        let result = wait_for_launch(&path, &mut child, Instant::now() + PROCESS_TIMEOUT);
        thread::spawn(move || {
            let _ = child.wait();
        });
        result
    }

    pub fn record(&self, id: &str) -> Result<SessionRecord> {
        let record = SessionRecord::load(&self.record_path(id)?)?;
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
                let record = SessionRecord::load(&path)?;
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
            // Read again after reaping so a final worker update wins over the older snapshot.
            let mut final_record = SessionRecord::load(path)?;
            if final_record.stage == Stage::Starting {
                final_record.stage = Stage::ReconnectRequired;
                final_record.authorization = None;
                final_record.reason = Some("The local worker exited during startup.".into());
                final_record.save(path)?;
            }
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
    let _lock = journal::try_lock(&path.with_file_name("worker.lock"))?;
    let mut record = state.record(id)?;
    if record.stage != Stage::Starting || record.authorization.is_none() {
        return Err(reconnect());
    }
    let result = run_worker(state, &path, &mut record);
    if let Err(error) = &result {
        record.reason = Some(error.message().to_owned());
        record.stage = Stage::ReconnectRequired;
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
    let (live, _claim) = match record.attachment.clone() {
        Some(spec) => {
            let claim = claim_source(&spec.source)?;
            (adapter.connect(spec)?, claim)
        }
        None => {
            let live = adapter.start(LaunchSpec {
                agent: record.agent.clone(),
                runtime_dir: runtime.path().to_owned(),
                private_state: state
                    .root
                    .parent()
                    .and_then(Path::parent)
                    .expect("CLI configuration root")
                    .to_owned(),
                model: None,
            })?;
            match claim_source(&live.source) {
                Ok(claim) => (live, claim),
                Err(error) => {
                    abandon_launch(&live, runtime, &socket_path);
                    return Err(error);
                }
            }
        }
    };
    record.stage = Stage::Ready;
    record.source = Some(live.source.clone());
    record.terminal = live.terminal.clone();
    record.control = Some(control);
    if let Err(error) = record.save(path) {
        if record.owner == Ownership::Managed {
            abandon_launch(&live, runtime, &socket_path);
        }
        return Err(error);
    }

    let mut active = Worker {
        live,
        events: VecDeque::new(),
        closing: false,
        adapter_ended: false,
    };
    let result = (|| {
        loop {
            active.drain(record, path)?;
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
                && matches!(record.stage, Stage::Stopped | Stage::Disconnected)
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
    events: VecDeque<Delivery>,
    closing: bool,
    adapter_ended: bool,
}

impl Worker {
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

        // Serialize revision validation with local agent updates through the reply.
        let _agent_lock;
        if matches!(
            request.action,
            RequestAction::Poll { .. }
                | RequestAction::Dispatch {
                    command: SessionCommand::Send { .. } | SessionCommand::Interrupt { .. }
                }
        ) {
            _agent_lock = state.lock_agents()?;
            if !state.agent_is_current(&record.agent) {
                return write_frame(&mut stream, &Reply::Denied);
            }
        }
        let reply = match request.action {
            RequestAction::Inspect => Reply::Ready {
                instance: request.instance,
                binding: request.binding,
            },
            RequestAction::Dispatch { command } => match self.dispatch(command, record, path) {
                Ok(event) => Reply::Event { event },
                Err(_) => Reply::Denied,
            },
            RequestAction::Poll { ack } => match self.ack(ack, record, path) {
                Ok(()) => Reply::Events {
                    events: self.events.iter().cloned().collect(),
                },
                Err(_) => Reply::Denied,
            },
        };
        write_frame(&mut stream, &reply)
    }

    fn dispatch(
        &mut self,
        command: SessionCommand,
        record: &mut SessionRecord,
        path: &Path,
    ) -> Result<SessionEvent> {
        match command {
            SessionCommand::Send { id, turn_id, text } => {
                require_id(&id)?;
                require_id(&turn_id)?;
                if text.trim().is_empty()
                    || text.len() > 32 * 1024
                    || record.stage != Stage::Ready
                    || self.closing
                    || record.completed_command_ids.contains(&id)
                {
                    return Err(reconnect());
                }
                if let Some(pending) = &record.pending {
                    return Ok(
                        if pending.id == id && pending.stage == CommandStage::OutcomeUnknown {
                            SessionEvent::OutcomeUnknown { id }
                        } else {
                            SessionEvent::Busy { id }
                        },
                    );
                }
                let mut next = record.clone();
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
                self.live
                    .commands
                    .try_send(AdapterCommand::Interrupt { turn_id: turn })
                    .map_err(|_| reconnect())?;
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::Stop { id } if record.owner == Ownership::Managed => {
                require_id(&id)?;
                if self.closing {
                    return Err(reconnect());
                }
                let mut next = record.clone();
                next.stage = Stage::Stopping;
                next.reason = None;
                next.save(path)?;
                if self.live.commands.try_send(AdapterCommand::Stop).is_err() {
                    next.stage = Stage::ReconnectRequired;
                    next.reason = Some("The controller could not send Stop to the adapter.".into());
                    next.save(path)?;
                    *record = next;
                    return Err(reconnect());
                }
                *record = next;
                self.closing = true;
                Ok(SessionEvent::Accepted { id })
            }
            SessionCommand::Disconnect { id } if record.owner == Ownership::External => {
                require_id(&id)?;
                let mut next = record.clone();
                next.stage = Stage::Disconnected;
                next.authorization = None;
                if let Some(pending) = &mut next.pending {
                    pending.stage = CommandStage::OutcomeUnknown;
                }
                next.save(path)?;
                *record = next;
                self.closing = true;
                let _ = self.live.commands.try_send(AdapterCommand::Disconnect);
                Ok(SessionEvent::Disconnected)
            }
            _ => Err(reconnect()),
        }
    }

    fn push(&mut self, record: &SessionRecord, event: SessionEvent) {
        let position = self
            .events
            .back()
            .map_or(record.last_confirmed_position, |event| event.position)
            + 1;
        self.events.push_back(Delivery { position, event });
    }

    fn ack(&mut self, ack: u64, record: &mut SessionRecord, path: &Path) -> Result<()> {
        if ack <= record.last_confirmed_position {
            return Ok(());
        }
        if self.events.back().is_none_or(|last| ack > last.position) {
            return Err(reconnect());
        }
        let mut next = record.clone();
        let mut delivered = 0;
        for delivery in self
            .events
            .iter()
            .take_while(|delivery| delivery.position <= ack)
        {
            if let SessionEvent::Completed { id, .. } | SessionEvent::Busy { id } = &delivery.event
            {
                next.completed_command_ids.push(id.clone());
                next.pending = None;
            }
            delivered += 1;
        }
        next.last_confirmed_position = ack;
        next.save(path)?;
        *record = next;
        self.events.drain(..delivered);
        Ok(())
    }

    fn unknown(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        if let Some(pending) = &mut record.pending
            && pending.stage != CommandStage::OutcomeUnknown
        {
            pending.stage = CommandStage::OutcomeUnknown;
            let id = pending.id.clone();
            record.save(path)?;
            self.push(record, SessionEvent::OutcomeUnknown { id });
        }
        Ok(())
    }

    fn drain(&mut self, record: &mut SessionRecord, path: &Path) -> Result<()> {
        if self.adapter_ended {
            return Ok(());
        }
        loop {
            match self.live.events.try_recv() {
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
                        record.save(path)?;
                        self.push(
                            record,
                            SessionEvent::Started {
                                id,
                                turn_id: remote_turn,
                                harness_turn_id: turn_id,
                            },
                        );
                    }
                }
                Ok(AdapterEvent::Finished {
                    turn_id,
                    text,
                    status,
                }) => {
                    if let Some(pending) = record.pending.as_ref().filter(|pending| {
                        pending.harness_turn_id.as_deref() == Some(&turn_id)
                            && pending.stage == CommandStage::Accepted
                    }) {
                        self.push(
                            record,
                            SessionEvent::Completed {
                                id: pending.id.clone(),
                                turn_id: pending.turn_id.clone(),
                                harness_turn_id: turn_id,
                                text,
                                status,
                            },
                        );
                    }
                }
                Ok(AdapterEvent::Busy) => {
                    if let Some(pending) = &record.pending {
                        self.push(
                            record,
                            SessionEvent::Busy {
                                id: pending.id.clone(),
                            },
                        );
                    }
                }
                Ok(AdapterEvent::OutcomeUnknown) => self.unknown(record, path)?,
                Ok(AdapterEvent::ReconnectRequired { reason }) => {
                    if record.stage == Stage::Stopping {
                        continue;
                    }
                    if reason.is_some() {
                        record.reason = reason;
                    }
                    let previous = record.stage;
                    record.stage = Stage::ReconnectRequired;
                    record.save(path)?;
                    if previous != Stage::ReconnectRequired {
                        self.push(record, SessionEvent::ReconnectRequired);
                    }
                }
                Ok(AdapterEvent::StopFailed { reason }) => {
                    record.stage = Stage::ReconnectRequired;
                    record.reason = Some(reason.clone());
                    record.save(path)?;
                    self.closing = false;
                    self.push(record, SessionEvent::StopFailed { reason });
                }
                Ok(AdapterEvent::Stopped) => {
                    self.unknown(record, path)?;
                    record.stage = Stage::Stopped;
                    record.reason = None;
                    record.save(path)?;
                    self.push(record, SessionEvent::Stopped);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if matches!(record.stage, Stage::Ready | Stage::Stopping) {
                        self.unknown(record, path)?;
                        record.stage = Stage::ReconnectRequired;
                        record
                            .reason
                            .get_or_insert_with(|| "The local adapter channel has closed.".into());
                        record.save(path)?;
                        self.closing = false;
                        self.push(record, SessionEvent::ReconnectRequired);
                    }
                    self.adapter_ended = true;
                    break;
                }
            }
        }
        Ok(())
    }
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

fn claim_source(source: &Source) -> Result<File> {
    let root = Path::new("/tmp")
        .canonicalize()
        .map_err(|_| reconnect())?
        .join(format!("irich-sources-{}", owner_uid()));
    journal::private_dir(&root)?;
    let key = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&(&source.socket.path, &source.process, &source.thread_id,))
                .map_err(|_| reconnect())?
        )
    );
    journal::try_lock(&root.join(format!("{key}.lock"))).map_err(|_| {
        Error::new(
            6,
            "session_busy",
            "Another local session already holds this Codex conversation.",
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
            codex_home: None,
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
            stage: Stage::Starting,
            control: None,
            authorization: Some(journal::random_token::<32>().unwrap()),
            source: None,
            terminal: None,
            last_confirmed_position: 0,
            pending: None,
            pending_approval: None,
            completed_command_ids: Vec::new(),
            reason: None,
        };
        (runtime, state, record)
    }

    #[test]
    fn timed_out_launch_returns_the_existing_binding_and_does_not_spawn_again() {
        let (_runtime, state, mut record) = starting_session();
        let binding = &record.binding;
        let path = state.record_path(&binding.session_id).unwrap();
        record.save(&path).unwrap();
        let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let observed = wait_for_launch(&path, &mut child, Instant::now());
        let was_live = child.try_wait().unwrap().is_none();
        if was_live {
            child.kill().unwrap();
            child.wait().unwrap();
        }

        let started = observed.unwrap();
        assert!(was_live);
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
    }

    #[test]
    fn failed_stop_preserves_control_and_allows_a_second_stop() {
        let (_runtime, state, mut record) = starting_session();
        let path = state.record_path(&record.binding.session_id).unwrap();
        let socket = path.with_file_name("control.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let control = ControlIdentity {
            socket: SocketIdentity::read(&socket).unwrap(),
            process: ProcessIdentity::read(std::process::id()).unwrap(),
            instance: journal::random_id().unwrap(),
        };
        record.control = Some(control.clone());
        record.stage = Stage::Ready;
        let (commands, receive_commands) = std::sync::mpsc::sync_channel(1);
        let (send_events, events) = std::sync::mpsc::sync_channel(1);
        let mut worker = Worker {
            live: LiveSession {
                source: Source {
                    thread_id: "fixture-thread".into(),
                    socket: control.socket,
                    process: control.process,
                    profile: None,
                },
                terminal: None,
                commands,
                events,
            },
            events: VecDeque::new(),
            closing: false,
            adapter_ended: false,
        };

        let stop = || SessionCommand::Stop {
            id: journal::random_id().unwrap(),
        };
        worker.dispatch(stop(), &mut record, &path).unwrap();
        assert!(matches!(
            receive_commands.try_recv().unwrap(),
            AdapterCommand::Stop
        ));
        assert_eq!(record.stage, Stage::Stopping);

        send_events
            .send(AdapterEvent::StopFailed {
                reason: "fixture Screen exit failure".into(),
            })
            .unwrap();
        worker.drain(&mut record, &path).unwrap();
        assert!(!worker.closing);
        let persisted = SessionRecord::load(&path).unwrap();
        assert_eq!(persisted.stage, Stage::ReconnectRequired);
        assert_eq!(persisted.authorization, record.authorization);
        assert_eq!(persisted.control.unwrap().instance, control.instance);

        worker.dispatch(stop(), &mut record, &path).unwrap();
        assert!(matches!(
            receive_commands.try_recv().unwrap(),
            AdapterCommand::Stop
        ));
        send_events.send(AdapterEvent::Stopped).unwrap();
        worker.drain(&mut record, &path).unwrap();
        assert_eq!(record.stage, Stage::Stopped);
    }
}
