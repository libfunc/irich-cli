mod adapters;
mod approvals;
mod channel;
mod claude_workspace;
mod client;
mod config;
mod delivery;
mod journal;
mod pair;
mod service;
mod session;
mod terminal;
mod tools;
mod transfer;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use crate::{
    api::{Error, Result},
    auth::Profile,
    commands::print_result,
};
use config::{AgentOptions, AgentUpdate, Harness, StateDir};
use journal::{Offer, SessionRecord, Stage};
use session::{SessionCommand, SessionHost};

#[derive(Args)]
pub struct BridgeCommand {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Check local harnesses and configured agents without sending a message.
    Doctor {
        #[arg(long)]
        agent: Option<String>,
    },
    /// Manage locally configured agents.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Offer a specific conversation already loaded on a local App Server.
    Share {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        thread: String,
        #[arg(long)]
        socket: PathBuf,
    },
    /// Pair this device with the selected i.rich origin and account.
    Pair {
        #[arg(long, default_value = "Research device")]
        label: String,
        /// Explicitly select the exact account ID for non-interactive pairing.
        #[arg(long)]
        account: Option<String>,
        #[arg(long, value_enum, default_value = "keyring")]
        storage: pair::Storage,
    },
    /// Maintain the outbound device connection.
    Run,
    /// Manage explicitly installed per-user startup.
    Service {
        #[command(subcommand)]
        action: service::Action,
    },
    /// Forget the pairing on this device.
    Unpair,
    /// Show available offers and local session status for this CLI profile.
    Status,
    /// Enter or re-enter a detached local terminal.
    Attach {
        #[arg(allow_hyphen_values = true)]
        session_id: String,
    },
    /// Start a new local conversation and return its session ID.
    ///
    /// If the worker is still starting, use bridge status to follow the same session.
    Start {
        #[arg(long)]
        agent: String,
    },
    /// Connect a locally shared conversation without granting any website access.
    Connect {
        #[arg(allow_hyphen_values = true)]
        offer_id: String,
    },
    /// Reconnect to the previously verified local conversation.
    Recover {
        #[arg(allow_hyphen_values = true)]
        session_id: String,
    },
    /// Open the exact stopped Claude Code conversation here with its local channel.
    ClaudeResume {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        thread: String,
    },
    /// Stop a session and the terminal owned by its worker.
    Stop {
        #[arg(allow_hyphen_values = true)]
        session_id: String,
    },
    /// Disconnect a session while leaving its external conversation running.
    Disconnect {
        #[arg(allow_hyphen_values = true)]
        session_id: String,
    },
    #[command(hide = true)]
    SessionWorker {
        #[arg(allow_hyphen_values = true)]
        session_id: String,
    },
    #[command(hide = true)]
    ClaudeChannel { runtime: PathBuf },
}

#[derive(Subcommand)]
enum AgentCommand {
    Add(AgentOptions),
    List,
    Update(AgentUpdate),
    Remove { alias: String },
}

impl BridgeCommand {
    pub fn execute(&self, profile: &Profile, ca_cert: Option<&Path>) -> Result<()> {
        self.execute_local(profile, ca_cert, false)
    }

    pub fn execute_json(&self, profile: &Profile, ca_cert: Option<&Path>) -> Result<()> {
        self.execute_local(profile, ca_cert, true)
    }

    fn execute_local(
        &self,
        profile: &Profile,
        ca_cert: Option<&Path>,
        machine: bool,
    ) -> Result<()> {
        if let Action::ClaudeChannel { runtime } = &self.action {
            return channel::serve(runtime);
        }
        let state = StateDir::open(profile)?;
        let credentials = pair::Credentials::new(&state, profile)?;
        let value = match &self.action {
            Action::Doctor { agent } => doctor(&state, agent.as_deref())?,
            Action::Agent { command } => match command {
                AgentCommand::Add(options) => state.add(options)?.summary(),
                AgentCommand::Update(options) => state.update(options)?.summary(),
                AgentCommand::Remove { alias } => state.remove(alias)?.summary(),
                AgentCommand::List => {
                    json!({ "items":state.agents()?.iter().map(|agent| agent.summary()).collect::<Vec<_>>() })
                }
            },
            Action::Share {
                agent,
                thread,
                socket,
            } => {
                let offer = state.share(
                    &state.agent(agent)?,
                    socket,
                    thread,
                    credentials.device_id()?,
                )?;
                offer_summary(&offer)
            }
            Action::Pair {
                label,
                account,
                storage,
            } => {
                let _lock = journal::try_lock(&state.root.join("device.lock"))?;
                if !credentials.display()?.is_null() {
                    return Err(Error::usage(
                        "Unpair the existing device before replacing its credentials.",
                    ));
                }
                let client = client::BridgeClient::new(profile, &state, ca_cert)?;
                let (identity, account) = client.pair(label, account.as_deref())?;
                credentials.save(&identity, account, *storage)?;
                delivery::RelayJournal::initialize(&state, &identity.id)?;
                credentials.display()?
            }
            Action::Run => {
                let _lock = journal::try_lock(&state.root.join("device.lock"))?;
                let client = client::BridgeClient::new(profile, &state, ca_cert)?;
                return client.run(credentials.load()?);
            }
            Action::Service { action } => {
                if matches!(action, service::Action::Install) {
                    credentials.load()?;
                }
                service::execute(*action, &state, profile, ca_cert)?
            }
            Action::Unpair => {
                let _lock = journal::try_lock(&state.root.join("device.lock"))?;
                let saved = credentials.display()?;
                if let Some(device) = saved["device_id"].as_str() {
                    delivery::RelayJournal::open(&state, device)?.revoke(&state, device);
                }
                credentials.clear()?;
                json!({"paired": false})
            }
            Action::Status => json!({
                "device": credentials.display()?,
                "bridge_connected": tools::connected(&state.root),
                "origin": state.context.origin,
                "profile": state.context.profile,
                "sessions": state.session_records()?.iter().map(|record| session_summary(&state, record)).collect::<Vec<_>>(),
                "offers": state.offers()?.iter().map(offer_summary).collect::<Vec<_>>(),
            }),
            Action::Attach { session_id } => {
                let record = state.record(session_id)?;
                let target = record.terminal.as_ref().ok_or_else(|| {
                    Error::new(
                        6,
                        "continue_in_terminal",
                        "Continue in the original terminal for this conversation.",
                    )
                })?;
                return target.attach();
            }
            Action::Start { agent } => {
                let agent = state.agent(agent)?;
                let binding = session::local_binding(&agent)?;
                let session = state.start(agent, binding)?;
                session_summary(&state, &session)
            }
            Action::Connect { offer_id } => {
                session_summary(&state, &state.consume_offer(offer_id, None)?)
            }
            Action::Recover { session_id } => {
                session_summary(&state, &state.recover_host(session_id)?.record)
            }
            Action::ClaudeResume { agent, thread } => {
                return adapters::open_claude(
                    &state.agent(agent)?,
                    thread,
                    &state.context,
                    &state.root,
                );
            }
            Action::Stop { session_id } => lifecycle(&state, session_id, false)?,
            Action::Disconnect { session_id } => lifecycle(&state, session_id, true)?,
            Action::SessionWorker { session_id } => return session::worker(&state, session_id),
            Action::ClaudeChannel { .. } => unreachable!(),
        };
        print_result(&value, machine)
    }
}

fn doctor(state: &StateDir, agent: Option<&str>) -> Result<Value> {
    let agents = match agent {
        Some(alias) => vec![state.agent(alias)?],
        None => state.agents()?,
    };
    let items = agents
        .iter()
        .map(|agent| {
            let probe =
                adapters::for_harness(agent.harness).and_then(|adapter| adapter.probe(agent));
            let capabilities = match probe {
                Ok(value) => json!(value),
                Err(error) => json!({ "issues":[error.message()] }),
            };
            json!({"agent":agent.summary(),"capabilities":capabilities})
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "storage": "private",
        "screen": terminal::TerminalTarget::available(),
        "installed": {
            "codex": installed_version(Harness::Codex),
            "claude_code": installed_version(Harness::ClaudeCode),
        },
        "items":items,
    }))
}

fn installed_version(harness: Harness) -> Option<String> {
    let binary = config::executable(Path::new(harness.binary_name())).ok()?;
    let output = Command::new(binary)
        .arg("--version")
        .env_clear()
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let version = String::from_utf8(output.stdout).ok()?;
    let version = version.trim();
    (!version.is_empty() && version.len() <= 96 && !version.chars().any(char::is_control))
        .then(|| version.to_owned())
}

fn offer_summary(offer: &Offer) -> Value {
    json!({
        "id": offer.id,
        "code": offer.code(),
        "access": offer.source.source.profile.as_ref().map(adapters::EffectiveProfile::local_access),
        "mcp": offer.mcp_access(),
        "agent_id": offer.agent_id,
        "profile_revision": offer.profile_revision.to_string(),
        "expires_at": offer.expires_at,
        "warning": "The conversation retains its local permissions. Prior context may influence new replies.",
    })
}

fn session_summary(state: &StateDir, record: &SessionRecord) -> Value {
    let stage = if record.stage == Stage::Ready
        && (!state.agent_is_current(&record.agent) || SessionHost::recover(record.clone()).is_err())
    {
        Stage::ReconnectRequired
    } else {
        record.stage
    };
    let outcome_unknown = record.pending.as_ref().is_some_and(|pending| {
        pending.stage == journal::CommandStage::OutcomeUnknown || stage == Stage::ReconnectRequired
    }) || record.deliveries.has_unacknowledged_outcome_unknown();
    json!({
        "session_id": record.binding.session_id,
        "agent_id": record.binding.agent_id,
        "ownership": record.owner,
        "state": stage,
        "outcome_unknown": outcome_unknown,
        "effective_profile": record.source.as_ref().and_then(|source| source.profile.as_ref()),
        "terminal": record.terminal.as_ref().is_some_and(|target| target.is_live()),
        "reason": record.reason,
    })
}

fn lifecycle(state: &StateDir, session_id: &str, disconnect: bool) -> Result<Value> {
    let stage = if disconnect {
        Stage::Disconnected
    } else {
        Stage::Stopped
    };
    let record = state.record(session_id)?;
    if record.stage == stage {
        return Ok(session_summary(state, &record));
    }
    let host = if record
        .control
        .as_ref()
        .is_some_and(|control| control.process.is_live())
    {
        SessionHost::from_record(record)
    } else {
        state.recover_host(session_id)?
    };
    let id = journal::random_id()?;
    if disconnect {
        host.dispatch(SessionCommand::Disconnect { id })?;
    } else {
        host.dispatch(SessionCommand::Stop { id })?;
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let record = state.record(session_id)?;
        if record.stage == stage {
            return Ok(session_summary(state, &record));
        }
        if !disconnect && record.stage == Stage::ReconnectRequired {
            let detail = record
                .reason
                .as_deref()
                .unwrap_or("Owned process exit could not be verified.");
            return Err(Error::new(
                6,
                "stop_incomplete",
                format!("{detail} Retry bridge stop {session_id}."),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(Error::new(
        6,
        "outcome_unknown",
        "The local worker did not confirm the lifecycle change.",
    ))
}
