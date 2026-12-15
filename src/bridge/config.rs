use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    #[default]
    Workspace,
    IrichOnly,
    Custom,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    Codex,
    ClaudeCode,
}

#[derive(Args)]
pub struct AgentOptions {
    pub alias: String,
    #[arg(long, value_enum)]
    pub harness: Harness,
    #[arg(long)]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value = "workspace")]
    pub profile_mode: ProfileMode,
    #[arg(long)]
    pub binary: Option<PathBuf>,
    /// Pin the model used for new managed conversations.
    #[arg(long)]
    pub model: Option<String>,
    #[arg(long)]
    pub codex_home: Option<PathBuf>,
    /// Dedicated Claude Code configuration and login directory.
    #[arg(long)]
    pub claude_home: Option<PathBuf>,
    /// Locally opt in to testing the Claude development channel.
    #[arg(long)]
    pub claude_development_channel: bool,
    /// Installed and allowlisted Claude channel plugin, as plugin@marketplace.
    #[arg(long, conflicts_with = "claude_development_channel")]
    pub claude_channel_plugin: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub workspace_alias: Option<String>,
}

#[derive(Args)]
pub struct AgentUpdate {
    pub alias: String,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub workspace_alias: Option<String>,
    #[arg(long, value_enum)]
    pub profile_mode: Option<ProfileMode>,
    #[arg(long)]
    pub binary: Option<PathBuf>,
    /// Pin the model used for new managed conversations.
    #[arg(long)]
    pub model: Option<String>,
    #[arg(long)]
    pub codex_home: Option<PathBuf>,
    #[arg(long)]
    pub claude_home: Option<PathBuf>,
    #[arg(long)]
    pub claude_development_channel: Option<bool>,
    #[arg(long)]
    pub claude_channel_plugin: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentConfig {
    pub id: String,
    pub alias: String,
    pub name: String,
    pub workspace: PathBuf,
    pub workspace_alias: String,
    pub mode: ProfileMode,
    pub harness: Harness,
    pub binary: PathBuf,
    #[serde(default)]
    pub model: Option<String>,
    pub codex_home: Option<PathBuf>,
    #[serde(default)]
    pub claude_home: Option<PathBuf>,
    #[serde(default)]
    pub claude_development_channel: bool,
    #[serde(default)]
    pub claude_channel_plugin: Option<String>,
    pub revision: u64,
}

use std::{env, fs, os::unix::fs::PermissionsExt, path::Path};

use serde_json::{Value, json};

use super::journal::{self, JournalContext};
use crate::{
    api::{Error, Result},
    auth::Profile,
};

impl Harness {
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude",
        }
    }
}

impl AgentConfig {
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "alias": self.alias,
            "name": self.name,
            "harness": self.harness,
            "profile": self.mode,
            "model": self.model,
            "profile_revision": self.revision.to_string(),
            "workspace_alias": self.workspace_alias,
        })
    }
}

#[derive(Clone)]
pub struct StateDir {
    pub root: PathBuf,
    pub context: JournalContext,
}

impl StateDir {
    pub fn open(profile: &Profile) -> Result<Self> {
        let (dir, name, key) = profile.bridge_location();
        fs::create_dir_all(dir).map_err(|_| Error::local("Could not create the CLI directory."))?;
        let base = dir
            .canonicalize()
            .map_err(|_| Error::local("Could not resolve the CLI directory."))?
            .join("bridge");
        journal::private_dir(&base)?;
        let root = base.join(key);
        journal::private_dir(&root)?;
        Ok(Self {
            root,
            context: JournalContext {
                origin: profile.origin.origin().ascii_serialization(),
                profile: name.to_owned(),
            },
        })
    }

    pub fn agents(&self) -> Result<Vec<AgentConfig>> {
        Ok(
            journal::read_optional::<Vec<AgentConfig>>(&self.root.join("agents.json"))?
                .unwrap_or_default(),
        )
    }

    pub fn agent(&self, alias: &str) -> Result<AgentConfig> {
        self.agents()?
            .into_iter()
            .find(|agent| agent.alias == alias)
            .ok_or_else(|| Error::new(5, "agent_not_found", "No local agent has that alias."))
    }

    pub fn agent_is_current(&self, profile: &AgentConfig) -> bool {
        self.agent(&profile.alias)
            .is_ok_and(|agent| agent.id == profile.id && agent.revision == profile.revision)
    }

    pub fn lock_agents(&self) -> Result<fs::File> {
        journal::lock(&self.root.join("agents.lock"))
    }

    pub fn add(&self, options: &AgentOptions) -> Result<AgentConfig> {
        validate_alias(&options.alias)?;
        let _lock = self.lock_agents()?;
        let mut agents = self.agents()?;
        if agents.iter().any(|agent| agent.alias == options.alias) {
            return Err(Error::new(
                6,
                "agent_exists",
                "That local agent alias is in use.",
            ));
        }
        let agent = AgentConfig {
            id: journal::random_id()?,
            alias: options.alias.clone(),
            name: display_name(options.name.as_deref().unwrap_or(&options.alias))?,
            workspace: self.workspace(&options.workspace)?,
            workspace_alias: display_name(
                options.workspace_alias.as_deref().unwrap_or(&options.alias),
            )?,
            mode: options.profile_mode,
            harness: options.harness,
            binary: executable(
                options
                    .binary
                    .as_deref()
                    .unwrap_or(Path::new(options.harness.binary_name())),
            )?,
            model: options.model.as_deref().map(model_name).transpose()?,
            codex_home: options.codex_home.as_deref().map(directory).transpose()?,
            claude_home: options.claude_home.as_deref().map(directory).transpose()?,
            claude_development_channel: options.claude_development_channel,
            claude_channel_plugin: options
                .claude_channel_plugin
                .as_deref()
                .map(channel_plugin)
                .transpose()?,
            revision: 1,
        };
        agents.push(agent.clone());
        journal::save(&self.root.join("agents.json"), &agents)?;
        Ok(agent)
    }

    pub fn update(&self, options: &AgentUpdate) -> Result<AgentConfig> {
        let _lock = self.lock_agents()?;
        let mut agents = self.agents()?;
        let agent = agents
            .iter_mut()
            .find(|agent| agent.alias == options.alias)
            .ok_or_else(|| Error::new(5, "agent_not_found", "No local agent has that alias."))?;
        let previous = agent.clone();
        if let Some(name) = &options.name {
            agent.name = display_name(name)?;
        }
        if let Some(alias) = &options.workspace_alias {
            agent.workspace_alias = display_name(alias)?;
        }
        if let Some(path) = &options.workspace {
            agent.workspace = self.workspace(path)?;
        }
        if let Some(mode) = options.profile_mode {
            agent.mode = mode;
        }
        if let Some(binary) = &options.binary {
            agent.binary = executable(binary)?;
        }
        if let Some(model) = &options.model {
            agent.model = Some(model_name(model)?);
        }
        if let Some(home) = &options.codex_home {
            agent.codex_home = Some(directory(home)?);
        }
        if let Some(home) = &options.claude_home {
            agent.claude_home = Some(directory(home)?);
        }
        if let Some(development) = options.claude_development_channel {
            agent.claude_development_channel = development;
            if development {
                agent.claude_channel_plugin = None;
            }
        }
        if let Some(plugin) = &options.claude_channel_plugin {
            agent.claude_channel_plugin = Some(channel_plugin(plugin)?);
            agent.claude_development_channel = false;
        }
        if agent.workspace != previous.workspace
            || agent.binary != previous.binary
            || agent.model != previous.model
            || agent.codex_home != previous.codex_home
            || agent.claude_home != previous.claude_home
            || agent.claude_development_channel != previous.claude_development_channel
            || agent.claude_channel_plugin != previous.claude_channel_plugin
            || agent.mode != previous.mode
        {
            agent.revision = agent
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::local("The local profile revision is exhausted."))?;
        }
        let result = agent.clone();
        journal::save(&self.root.join("agents.json"), &agents)?;
        Ok(result)
    }

    pub fn remove(&self, alias: &str) -> Result<AgentConfig> {
        let _lock = self.lock_agents()?;
        let mut agents = self.agents()?;
        let index = agents
            .iter()
            .position(|agent| agent.alias == alias)
            .ok_or_else(|| Error::new(5, "agent_not_found", "No local agent has that alias."))?;
        let removed = agents.remove(index);
        journal::save(&self.root.join("agents.json"), &agents)?;
        Ok(removed)
    }

    fn workspace(&self, path: &Path) -> Result<PathBuf> {
        let path = directory(path)?;
        let config = self
            .root
            .parent()
            .and_then(Path::parent)
            .expect("CLI configuration root");
        if config.starts_with(&path) || path.starts_with(config) {
            return Err(Error::usage(
                "Choose a workspace separate from the CLI configuration directory.",
            ));
        }
        Ok(path)
    }
}

fn model_name(model: &str) -> Result<String> {
    if model.is_empty()
        || model.len() > 128
        || !model.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b':')
        })
    {
        return Err(Error::usage("Enter an exact local model name."));
    }
    Ok(model.to_owned())
}

fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty()
        || alias.len() > 48
        || !alias
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte))
    {
        return Err(Error::usage(
            "Use 1–48 lowercase letters, digits, underscores or hyphens for the agent alias.",
        ));
    }
    Ok(())
}

fn channel_plugin(plugin: &str) -> Result<String> {
    let is_component = |value: &str| {
        !value.is_empty()
            && value.len() <= 64
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
    };
    if !plugin
        .split_once('@')
        .is_some_and(|(name, marketplace)| is_component(name) && is_component(marketplace))
    {
        return Err(Error::usage(
            "Use plugin@marketplace for the approved Claude Code channel.",
        ));
    }
    Ok(plugin.to_owned())
}

fn display_name(name: &str) -> Result<String> {
    if name.trim().is_empty() || name.len() > 120 || name.chars().any(char::is_control) {
        return Err(Error::usage(
            "Choose a name with 1–120 bytes and no control characters.",
        ));
    }
    Ok(name.to_owned())
}

fn directory(path: &Path) -> Result<PathBuf> {
    let resolved = path
        .canonicalize()
        .map_err(|_| Error::usage("The configured directory is unavailable."))?;
    if !resolved.is_dir() || resolved.to_str().is_none() {
        return Err(Error::usage(
            "The configured path must be a UTF-8 directory.",
        ));
    }
    Ok(resolved)
}

pub fn executable(path: &Path) -> Result<PathBuf> {
    let is_executable = |p: &Path| {
        let metadata = p.metadata().ok()?;
        (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
            .then(|| p.canonicalize().ok())
            .flatten()
    };
    let found = if path.components().count() == 1 && !path.is_absolute() {
        env::var_os("PATH").and_then(|paths| {
            env::split_paths(&paths)
                .filter(|dir| dir.is_absolute())
                .find_map(|dir| is_executable(&dir.join(path)))
        })
    } else {
        is_executable(path)
    };
    found.ok_or_else(|| {
        Error::new(
            5,
            "binary_unavailable",
            "The configured executable was not found.",
        )
    })
}
