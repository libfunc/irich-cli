use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use std::{
    collections::HashSet,
    io::{self, Write},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use crate::{
    api::{Api, Error, Result, http_client, revision, string},
    auth::{Profile, Session, operation},
    check_interrupt,
    files::{
        Destination, Format, ImportMode, ImportOptions, ImportTarget, UploadInput,
        commit_inspected, confirm, read_json_object, read_text,
    },
};

/// Query i.rich Research and work with versioned Datasets.
#[derive(Parser)]
#[command(version)]
pub struct Cli {
    /// Select a profile and its independent OAuth session.
    #[arg(long, global = true, default_value = "default")]
    profile: String,
    /// Override the service origin for this invocation.
    #[arg(long, global = true)]
    origin: Option<String>,
    /// Additional trusted PEM CA certificates for this invocation.
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,
    /// Emit one JSON result on stdout. Errors and progress go to stderr.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage local agents and attach to interactive sessions.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Bridge(crate::bridge::BridgeCommand),
    /// Authorize the profile in your browser using OAuth with PKCE.
    Login {
        /// Print the authorization URL for opening manually.
        #[arg(long)]
        no_browser: bool,
    },
    /// Revoke the profile's connection and remove its local credentials.
    Logout,
    /// Inspect the selected account and connection on the service.
    Whoami,
    /// Inspect or save non-secret profile settings.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Inspect Research sources and schemas.
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
    /// Validate, save, run or export SQL.
    Query {
        #[command(subcommand)]
        command: QueryCommand,
    },
    /// Manage Dataset versions, imports and exports.
    Dataset {
        #[command(subcommand)]
        command: DatasetCommand,
    },
    /// Inspect coverage and manage explicitly requested history backfills.
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// Show the origin selected for the profile.
    Show,
    /// Persist the selected profile's --origin.
    Set,
}

#[derive(Subcommand)]
enum CatalogCommand {
    List,
    Schema {
        /// Source ID, Research object ID or exact library title.
        name: String,
        #[arg(long, value_enum)]
        kind: Option<SchemaKind>,
        #[arg(long)]
        version: Option<u32>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum SchemaKind {
    Builtin,
    Projection,
    Query,
    Dataset,
}

impl SchemaKind {
    fn wire(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Projection => "projection",
            Self::Query => "query",
            Self::Dataset => "dataset",
        }
    }
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct Definition {
    /// Path to a UTF-8 SQL file.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Path to a complete JSON QuerySpec.
    #[arg(long)]
    spec: Option<PathBuf>,
}

impl Definition {
    fn spec(
        &self,
        title: Option<&str>,
        methodology: Option<&str>,
        parameters: &Value,
    ) -> Result<Value> {
        match (&self.spec, &self.file) {
            (Some(path), None) => {
                if title.is_some() || methodology.is_some() {
                    return Err(Error::usage(
                        "With --spec, set title and methodology inside the JSON QuerySpec.",
                    ));
                }
                read_json_object(path)
            }
            (None, Some(path)) => {
                let definitions = parameters
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(key, value)| {
                        let value_type = value["type"].as_str().ok_or_else(|| {
                            Error::usage(
                                "Parameters must use Research tagged values with type and value.",
                            )
                        })?;
                        Ok((key.clone(), json!({"value_type":value_type})))
                    })
                    .collect::<Result<Map<String, Value>>>()?;
                let title = title
                    .or_else(|| path.file_stem().and_then(|stem| stem.to_str()))
                    .unwrap_or("SQL query");
                Ok(
                    json!({"format_version":1, "title":title, "methodology":methodology.unwrap_or(""),
                    "sql":read_text(path)?, "parameters":definitions, "result":{"columns":[]}}),
                )
            }
            _ => Err(Error::usage("Supply --file or --spec.")),
        }
    }
}

#[derive(Args)]
struct Versioned {
    /// Opaque ID or exact library title.
    name: String,
    #[arg(long)]
    version: Option<u32>,
}

#[derive(Args)]
struct Versions {
    /// Opaque ID or exact library title.
    name: String,
    /// Cursor returned as next_before by the previous request.
    #[arg(long)]
    before: Option<u32>,
}

#[derive(Args)]
struct Confirmation {
    #[arg(long)]
    yes: bool,
}

#[derive(Subcommand)]
enum QueryCommand {
    List {
        #[arg(long)]
        cursor: Option<String>,
    },
    Get(Versioned),
    Validate {
        #[command(flatten)]
        definition: Definition,
    },
    Create {
        #[command(flatten)]
        definition: Definition,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        methodology: Option<String>,
    },
    Update {
        /// Opaque ID or exact library title.
        name: String,
        #[command(flatten)]
        definition: Definition,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        methodology: Option<String>,
        /// Require this revision instead of the current head read by the command.
        #[arg(long)]
        expected_revision: Option<u32>,
        /// Confirm that changes to a published query can affect public readers.
        #[arg(long)]
        confirm_publication: bool,
    },
    Versions(Versions),
    Fork(Versioned),
    Restore {
        name: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        confirm_publication: bool,
        #[command(flatten)]
        approval: Confirmation,
    },
    Affected {
        name: String,
    },
    Run(Run),
    /// Retrieve the run receipt, status and coverage.
    Status {
        id: String,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
    },
    /// Retrieve one page, using next_cursor to request a later page.
    Rows {
        id: String,
        #[arg(long)]
        cursor: Option<u32>,
    },
    Cancel {
        id: String,
    },
    /// Save an authorized run result to a file.
    Export {
        id: String,
        #[command(flatten)]
        destination: Destination,
    },
    /// Create a private Dataset from a run without downloading its rows.
    Materialize {
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        confirm_partial: bool,
    },
}

#[derive(Args)]
struct Run {
    /// Opaque query ID or exact library title.
    #[arg(conflicts_with_all = ["file", "spec"], required_unless_present_any = ["file", "spec"])]
    query: Option<String>,
    /// Path to inline SQL.
    #[arg(long, conflicts_with = "spec")]
    file: Option<PathBuf>,
    /// Path to an inline JSON QuerySpec.
    #[arg(long)]
    spec: Option<PathBuf>,
    /// Version of a saved query.
    #[arg(long, requires = "query")]
    version: Option<u32>,
    /// JSON object of parameter names and tagged Research values.
    #[arg(long)]
    params: Option<PathBuf>,
    /// Return the run receipt immediately.
    #[arg(long, conflicts_with = "output")]
    detach: bool,
    /// Wait at most this many seconds for the run to finish.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Save the full authorized result to a file instead of printing rows.
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long, requires = "output", value_enum)]
    format: Option<Format>,
    /// Replace an existing file after a complete export.
    #[arg(long, requires = "output")]
    overwrite: bool,
}

#[derive(Args)]
struct ExistingImport {
    /// Opaque Dataset ID or exact library title.
    name: String,
    #[command(flatten)]
    input: UploadInput,
    #[command(flatten)]
    options: ImportOptions,
}

#[derive(Subcommand)]
enum DatasetCommand {
    List {
        #[arg(long)]
        cursor: Option<String>,
    },
    Get(Versioned),
    Versions(Versions),
    /// Read a page of available rows.
    Preview {
        #[command(flatten)]
        target: Versioned,
        /// Use with --version set to the version returned by the first page.
        #[arg(long, requires = "version")]
        cursor: Option<u32>,
    },
    Upload {
        #[command(flatten)]
        input: UploadInput,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        options: ImportOptions,
    },
    /// Replace the contents of an editable Dataset with a new version.
    Update(ExistingImport),
    Append(ExistingImport),
    Upsert(ExistingImport),
    /// Upload and inspect a file without modifying the catalog.
    Inspect(UploadInput),
    /// Submit a confirmed ImportCommand from JSON after inspecting an upload.
    Commit {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        approval: Confirmation,
    },
    Download {
        #[command(flatten)]
        target: Versioned,
        /// Select one or more columns. Repeat the flag for additional columns.
        #[arg(long = "column")]
        columns: Vec<String>,
        #[command(flatten)]
        destination: Destination,
    },
    Copy {
        #[command(flatten)]
        source: Versioned,
        #[arg(long)]
        name: String,
    },
    /// Recompute a refreshable Dataset against its saved Research definition.
    Refresh {
        name: String,
        #[arg(long)]
        confirm_partial: bool,
    },
    Restore {
        name: String,
        #[arg(long)]
        version: u32,
        #[command(flatten)]
        approval: Confirmation,
    },
    Pin {
        name: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        unpin: bool,
    },
    Affected {
        name: String,
    },
}

#[derive(Args)]
struct HistoryRange {
    /// Repeat for additional wallet addresses.
    #[arg(long = "wallet", required = true)]
    wallets: Vec<String>,
    /// First day (YYYY-MM-DD).
    #[arg(long)]
    start: String,
    /// Last day (YYYY-MM-DD).
    #[arg(long)]
    end: String,
}

impl HistoryRange {
    fn body(&self) -> Value {
        json!({"wallets":self.wallets, "start":self.start, "end":self.end})
    }
}

#[derive(Subcommand)]
enum HistoryCommand {
    Coverage(HistoryRange),
    Start {
        #[command(flatten)]
        window: HistoryRange,
        #[command(flatten)]
        approval: Confirmation,
        /// Reuse a caller-provided operation ID when retrying the same window.
        #[arg(long)]
        operation_id: Option<String>,
    },
    Status {
        id: String,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
    },
    Cancel {
        id: String,
    },
}

impl Cli {
    pub fn execute(&self) -> Result<()> {
        #[cfg(not(debug_assertions))]
        if std::env::var_os("IRICH_CONNECTED_TEST_VAULT").is_some() {
            return Err(Error::usage(
                "The Connected test vault requires a debug CLI.",
            ));
        }
        let profile = Profile::load(&self.profile, self.origin.as_deref())?;
        let value = match &self.command {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Command::Bridge(command) => {
                return if self.json {
                    command.execute_json(&profile, self.ca_cert.as_deref())
                } else {
                    command.execute(&profile, self.ca_cert.as_deref())
                };
            }
            Command::Profile { command } => {
                if matches!(command, ProfileCommand::Set) {
                    if self.origin.is_none() {
                        return Err(Error::usage(
                            "Use --origin to set the profile's service origin.",
                        ));
                    }
                    profile.save()?;
                }
                profile.display()
            }
            Command::Login { no_browser } => {
                Session::new(&profile, http_client(self.ca_cert.as_deref())?).login(*no_browser)?
            }
            Command::Logout => {
                Session::new(&profile, http_client(self.ca_cert.as_deref())?).logout()?
            }
            command => {
                let api = Api::new(&profile, http_client(self.ca_cert.as_deref())?);
                match command {
                    Command::Whoami => api.get(&["whoami"], &[])?,
                    Command::Catalog { command } => command.execute(&api)?,
                    Command::Query { command } => command.execute(&api)?,
                    Command::Dataset { command } => command.execute(&api)?,
                    Command::History { command } => command.execute(&api)?,
                    _ => unreachable!("Local commands are handled separately"),
                }
            }
        };
        if let Some(rows) = value["rows"].as_array() {
            notice_rows(&value, rows.len());
        }
        print_result(&value, self.json)?;
        if matches!(
            self.command,
            Command::Query {
                command: QueryCommand::Run(_)
                    | QueryCommand::Status { .. }
                    | QueryCommand::Rows { .. }
            }
        ) {
            check_run_status(&value)?;
        }
        if matches!(
            self.command,
            Command::History {
                command: HistoryCommand::Status { .. }
            }
        ) && matches!(value["state"].as_str(), Some("failed" | "cancelled"))
        {
            return Err(Error::from_work(
                &Value::Null,
                "The history job ended before completion.",
            ));
        }
        Ok(())
    }
}

impl CatalogCommand {
    fn execute(&self, api: &Api) -> Result<Value> {
        match self {
            Self::List => api.get(&["catalog"], &[]),
            Self::Schema {
                name,
                kind,
                version,
            } => {
                let get = |kind: SchemaKind| {
                    let schema = |id: &str| {
                        let mut params = vec![("kind", kind.wire().into()), ("id", id.to_owned())];
                        params.extend(number("version", *version));
                        api.get(&["schema"], &params)
                    };
                    let group = match kind {
                        SchemaKind::Query => "queries",
                        SchemaKind::Dataset => "datasets",
                        _ if version.is_some() => {
                            return Err(Error::usage(
                                "Only saved queries and Datasets have numbered versions.",
                            ));
                        }
                        _ => return schema(name),
                    };
                    resolve(api, group, name, schema).map(|(_, value)| value)
                };
                if let Some(kind) = kind {
                    return get(*kind);
                }
                match get(SchemaKind::Projection) {
                    Err(error) if error.exit == 5 => get(SchemaKind::Builtin),
                    result => result,
                }
            }
        }
    }
}

impl QueryCommand {
    fn execute(&self, api: &Api) -> Result<Value> {
        let group = "queries";
        match self {
            Self::List { cursor } => api.get(&[group], &cursor.as_ref().map(|value| ("cursor", value.clone())).into_iter().collect::<Vec<_>>()),
            Self::Get(target) => get_object(api, group, target),
            Self::Validate { definition } => api.post(&["validate"], &definition.spec(None, None, &Value::Null)?),
            Self::Create { definition, title, methodology } => {
                let spec = definition.spec(title.as_deref(), methodology.as_deref(), &Value::Null)?;
                api.post(&[group], &json!({"spec":spec, "expected_revision":0, "operation_id":operation()?}))
            }
            Self::Update { name, definition, title, methodology, expected_revision, confirm_publication } => {
                let (id, current) = lookup(api, group, name, None)?;
                let title = title.as_deref().or_else(|| definition.file.as_ref().and_then(|_| current["head"]["title"].as_str()));
                let methodology = methodology.as_deref().or_else(|| definition.file.as_ref().and_then(|_| current["methodology"].as_str()));
                let spec = definition.spec(title, methodology, &Value::Null)?;
                api.put(&[group, &id], &json!({"spec":spec, "expected_revision":expected_revision.unwrap_or(revision(&current)?),
                    "operation_id":operation()?, "confirm_publication":confirm_publication}))
            }
            Self::Versions(target) => list_versions(api, group, target),
            Self::Fork(target) => {
                let (id, _) = lookup(api, group, &target.name, target.version)?;
                api.post(&[group, &id, "fork"], &json!({"version":target.version, "operation_id":operation()?}))
            }
            Self::Restore { name, version, confirm_publication, approval } => {
                let (id, current) = lookup(api, group, name, None)?;
                confirm(approval.yes, "Restore this query version?", "Pass --yes to confirm a noninteractive restore.")?;
                api.post(&[group, &id, "versions", &version.to_string(), "restore"],
                    &json!({"expected_revision":revision(&current)?, "operation_id":operation()?, "confirm_publication":confirm_publication}))
            }
            Self::Affected { name } => affected(api, group, name),
            Self::Run(options) => options.execute(api),
            Self::Status { id, wait, timeout } => run_status(api, id, *wait, *timeout),
            Self::Rows { id, cursor } => api.get(&["runs", id, "rows"], &number("cursor", *cursor)),
            Self::Cancel { id } => {
                api.cancel_run(id)?;
                Ok(json!({"id":id, "cancelled":true}))
            }
            Self::Export { id, destination } => destination.run(api, id),
            Self::Materialize { id, name, confirm_partial } => api.post(&["materialize"],
                &json!({"run_id":id, "title":name, "operation_id":operation()?, "confirm_partial":confirm_partial})),
        }
    }
}

impl Run {
    fn execute(&self, api: &Api) -> Result<Value> {
        let parameters = self
            .params
            .as_deref()
            .map(read_json_object)
            .transpose()?
            .unwrap_or_else(|| json!({}));
        let input = if let Some(query) = &self.query {
            let (id, _) = lookup(api, "queries", query, self.version)?;
            json!({"kind":"saved", "reference":reference("query", &id, self.version)})
        } else {
            let definition = Definition {
                file: self.file.clone(),
                spec: self.spec.clone(),
            };
            json!({"kind":"inline", "spec":definition.spec(None, None, &parameters)?})
        };
        let receipt = api.post(&["runs"], &json!({"input":input, "parameters":parameters}))?;
        if self.detach {
            return Ok(receipt);
        }
        let id = string(&receipt, "id")?;
        eprintln!("Run {id} submitted.");
        let status = run_status(api, id, true, self.timeout)?;
        if !matches!(string(&status, "status")?, "ready" | "partial") {
            return Ok(status);
        }
        if let Some(destination) =
            Destination::optional(self.output.clone(), self.format, self.overwrite)
        {
            if status["status"] == "partial" {
                eprintln!("Run {id} is partial. Inspect coverage with query status.");
            }
            let mut receipt = destination.run(api, id)?;
            receipt["id"] = id.into();
            receipt["status"] = status["status"].clone();
            return Ok(receipt);
        }
        api.get(&["runs", id, "rows"], &[])
    }
}

impl DatasetCommand {
    fn execute(&self, api: &Api) -> Result<Value> {
        let group = "datasets";
        match self {
            Self::List { cursor } => api.get(
                &[group],
                &cursor
                    .as_ref()
                    .map(|value| ("cursor", value.clone()))
                    .into_iter()
                    .collect::<Vec<_>>(),
            ),
            Self::Get(target) => get_object(api, group, target),
            Self::Versions(target) => list_versions(api, group, target),
            Self::Preview { target, cursor } => {
                let mut query = number("version", target.version);
                query.extend(number("cursor", *cursor));
                resolve(api, group, &target.name, |id| {
                    api.get(&[group, id, "preview"], &query)
                })
                .map(|(_, value)| value)
            }
            Self::Upload {
                input,
                name,
                options,
            } => options.commit(api, input, ImportMode::Create, name, None),
            Self::Update(input) => input.execute(api, ImportMode::Replace),
            Self::Append(input) => input.execute(api, ImportMode::Append),
            Self::Upsert(input) => input.execute(api, ImportMode::Upsert),
            Self::Inspect(input) => Ok(input.inspect(api)?.response),
            Self::Commit { file, approval } => {
                commit_inspected(api, &read_json_object(file)?, approval.yes)
            }
            Self::Download {
                target,
                columns,
                destination,
            } => {
                let (id, _) = lookup(api, group, &target.name, target.version)?;
                destination.dataset(
                    api,
                    reference("dataset", &id, target.version),
                    columns.clone(),
                )
            }
            Self::Copy { source, name } => {
                let (id, _) = lookup(api, group, &source.name, source.version)?;
                api.post(&[group, &id, "copy"], &json!({"source":reference("dataset", &id, source.version), "title":name, "operation_id":operation()?}))
            }
            Self::Refresh {
                name,
                confirm_partial,
            } => {
                let (id, current) = lookup(api, group, name, None)?;
                api.post(&["refresh"], &json!({"target":reference("dataset", &id, None), "expected_revision":revision(&current)?,
                    "operation_id":operation()?, "confirm_partial":confirm_partial}))
            }
            Self::Restore {
                name,
                version,
                approval,
            } => {
                let (id, current) = lookup(api, group, name, None)?;
                confirm(
                    approval.yes,
                    "Restore this Dataset version?",
                    "Pass --yes to confirm a noninteractive restore.",
                )?;
                api.post(
                    &[group, &id, "restore"],
                    &json!({"source":reference("dataset", &id, Some(*version)),
                    "expected_revision":revision(&current)?, "operation_id":operation()?}),
                )
            }
            Self::Pin {
                name,
                version,
                unpin,
            } => {
                let (id, current) = lookup(api, group, name, None)?;
                api.put(
                    &[group, &id, "versions", &version.to_string(), "pin"],
                    &json!({"expected_revision":revision(&current)?, "pinned":!unpin}),
                )
            }
            Self::Affected { name } => affected(api, group, name),
        }
    }
}

impl ExistingImport {
    fn execute(&self, api: &Api, mode: ImportMode) -> Result<Value> {
        let (id, current) = lookup(api, "datasets", &self.name, None)?;
        let name = string(&current["head"], "title")?.to_owned();
        self.options.commit(
            api,
            &self.input,
            mode,
            &name,
            Some(ImportTarget { id, current }),
        )
    }
}

impl HistoryCommand {
    fn execute(&self, api: &Api) -> Result<Value> {
        match self {
            Self::Coverage(window) => api.post(&["history", "preview"], &window.body()),
            Self::Start {
                window,
                approval,
                operation_id,
            } => {
                confirm(
                    approval.yes,
                    "Start the requested history backfill?",
                    "Pass --yes to start a noninteractive backfill.",
                )?;
                let mut body = window.body();
                body["operation"] = operation_id.clone().map_or_else(operation, Ok)?.into();
                api.post(&["history"], &body)
            }
            Self::Status { id, wait, timeout } => {
                let fetch = || api.get(&["history", id], &[]);
                if *wait {
                    poll(fetch, "state", "History job", id, *timeout)
                } else {
                    fetch()
                }
            }
            Self::Cancel { id } => {
                let response = api.request(&["history", id, "cancel"], |client, url| {
                    Ok(client.post(url))
                })?;
                crate::api::read_response(response)
            }
        }
    }
}

fn lookup(api: &Api, group: &str, selector: &str, version: Option<u32>) -> Result<(String, Value)> {
    let query = number("version", version);
    resolve(api, group, selector, |id| api.get(&[group, id], &query))
}

/// Try the requested operation by opaque ID, then resolve a unique library title.
fn resolve(
    api: &Api,
    group: &str,
    selector: &str,
    get: impl Fn(&str) -> Result<Value>,
) -> Result<(String, Value)> {
    match get(selector) {
        Ok(value) => return Ok((selector.to_owned(), value)),
        Err(error) if error.is_object_not_found() => (),
        Err(error) => return Err(error),
    }
    let mut found = None;
    let mut query = Vec::new();
    let mut seen_cursors = HashSet::new();
    loop {
        let page = api.get(&[group], &query)?;
        let items = page["items"]
            .as_array()
            .ok_or_else(|| Error::protocol("A library page is missing items."))?;
        for item in items {
            if item["title"].as_str() == Some(selector) {
                if found.is_some() {
                    return Err(Error::new(
                        6,
                        "ambiguous_title",
                        "More than one library item has this exact title. Specify its ID.",
                    ));
                }
                found = Some(string(item, "id")?.to_owned());
            }
        }
        let Some(next) = page["next_cursor"].as_str() else {
            break;
        };
        if !seen_cursors.insert(next.to_owned()) {
            return Err(Error::protocol("The service repeated a library cursor."));
        }
        query = vec![("cursor", next.to_owned())];
    }
    let id = found.ok_or_else(|| {
        Error::new(
            5,
            "not_found",
            "No accessible ID or exact library title matched.",
        )
    })?;
    Ok((id.clone(), get(&id)?))
}

fn get_object(api: &Api, group: &str, target: &Versioned) -> Result<Value> {
    lookup(api, group, &target.name, target.version).map(|(_, value)| value)
}

fn list_versions(api: &Api, group: &str, target: &Versions) -> Result<Value> {
    let query = number("before", target.before);
    resolve(api, group, &target.name, |id| {
        api.get(&[group, id, "versions"], &query)
    })
    .map(|(_, value)| value)
}

fn affected(api: &Api, group: &str, name: &str) -> Result<Value> {
    resolve(api, group, name, |id| {
        api.get(&[group, id, "affected"], &[])
    })
    .map(|(_, value)| value)
}

fn reference(kind: &str, id: &str, version: Option<u32>) -> Value {
    let version = version.map_or_else(|| json!("latest"), |version| json!({"version":version}));
    json!({"kind":kind, "id":id, "version":version})
}

fn number(field: &str, value: Option<u32>) -> Vec<(&str, String)> {
    value
        .map(|value| (field, value.to_string()))
        .into_iter()
        .collect()
}

fn run_status(api: &Api, id: &str, wait: bool, timeout: u64) -> Result<Value> {
    let fetch = || api.get(&["runs", id], &[]);
    if wait {
        poll(fetch, "status", "Run", id, timeout)
    } else {
        fetch()
    }
}

fn poll(
    fetch: impl Fn() -> Result<Value>,
    field: &str,
    label: &str,
    id: &str,
    timeout: u64,
) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut previous = String::new();
    loop {
        check_interrupt()?;
        let value = fetch()?;
        let status = string(&value, field)?;
        if !matches!(status, "queued" | "running") {
            return Ok(value);
        }
        if status != previous {
            eprintln!("{label} {id} is {status}.");
            previous = status.to_owned();
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                9,
                "wait_timeout",
                format!("Stopped waiting for {label} {id}. Use its status command to check again."),
            ));
        }
        thread::sleep(remaining.min(Duration::from_secs(1)));
    }
}

fn check_run_status(value: &Value) -> Result<()> {
    match value["status"].as_str() {
        Some("failed" | "cancelled" | "expired") => Err(Error::from_work(
            &value["issue"],
            "The Research run ended without a result.",
        )),
        Some("partial") if value.get("output").is_none() => {
            eprintln!(
                "The Research run is partial. Check its coverage and issue in JSON or query status."
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

fn notice_rows(value: &Value, count: usize) {
    if value["restricted"] == true {
        eprintln!(
            "Research marked this result as restricted. Check the returned metadata for available data."
        );
    }
    if value["preview"] == true {
        eprintln!(
            "Preview: {count} rows. A full export requires export rights for the connection and its sources."
        );
    }
    if value["preview_limited"] == true {
        eprintln!("The preview row limit was reached.");
    }
    if let Some(cursor) = value["next_cursor"].as_u64() {
        if let Some(version) = value["dataset"]["version"].as_u64() {
            eprintln!("Next page: pass --version {version} --cursor {cursor} to dataset preview.");
        } else {
            eprintln!("Next cursor {cursor}");
        }
    }
}

pub(crate) fn print_result(value: &Value, machine: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    let write_error = |_| Error::local("Could not write command output.");
    if machine {
        return writeln!(out, "{value}").map_err(write_error);
    }
    let schema = value.get("schema").unwrap_or(&value["dataset"]["schema"]);
    if let (Some(rows), Some(columns)) = (value["rows"].as_array(), schema["columns"].as_array()) {
        let headers: Vec<_> = columns
            .iter()
            .filter_map(|column| column["name"].as_str())
            .collect();
        if !headers.is_empty() {
            let headings = headers
                .iter()
                .map(|name| cell(&json!(name)))
                .collect::<Vec<_>>();
            writeln!(out, "{}", headings.join("\t")).map_err(write_error)?;
            for row in rows {
                let values = headers
                    .iter()
                    .map(|column| cell(&row[*column]))
                    .collect::<Vec<_>>();
                writeln!(out, "{}", values.join("\t")).map_err(write_error)?;
            }
            return Ok(());
        }
    }
    let formatted = serde_json::to_string_pretty(value)
        .map_err(|_| Error::local("Could not format command output."))?;
    writeln!(out, "{formatted}").map_err(write_error)
}

fn cell(value: &Value) -> String {
    if let Some(text) = value
        .as_str()
        .filter(|text| !text.is_empty() && !text.chars().any(char::is_control))
    {
        text.to_owned()
    } else {
        value.to_string()
    }
}
