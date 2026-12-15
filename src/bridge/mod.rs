mod adapters;
mod config;
mod journal;
mod session;
mod terminal;

use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};

use crate::{api::Result, auth::Profile};
use config::{AgentOptions, AgentUpdate};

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
    /// Show available offers and local session status for this CLI profile.
    Status,
    /// Enter or re-enter a detached local terminal.
    Attach { session_id: String },
    #[command(hide = true)]
    SessionWorker { session_id: String },
}

#[derive(Subcommand)]
enum AgentCommand {
    Add(AgentOptions),
    List,
    Update(AgentUpdate),
    Remove { alias: String },
}

impl BridgeCommand {
    pub fn execute(&self, profile: &Profile, ca_cert: Option<&Path>, json: bool) -> Result<()> {
        todo!()
    }
}
