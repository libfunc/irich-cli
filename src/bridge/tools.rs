//! Scope local harness calls to a verified source and the current relay grant.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{
    adapters,
    client::{Address, BridgeClient, Connection, Frame, RPC_LIMIT, RelayBinding},
    config::{Harness, ProfileMode},
    delivery::{RelayJournal, addressed},
    journal::{self, Stage},
    pair::DeviceIdentity,
    terminal::{ProcessIdentity, SocketIdentity},
    transfer::{OutputRef, OutputRegistry, Permit, TurnKey},
};
use crate::api::{Error, Result};

const MANIFEST: &str = "tools.json";
const TIMEOUT: Duration = Duration::from_secs(120);
const LOCAL_LIMIT: u64 = RPC_LIMIT as u64;
const LOCAL_TOOLS: &[&str] = &["irich_list", "irich_call", "irich_tab", "irich_file"];

#[derive(Serialize, Deserialize)]
struct Endpoint {
    socket: SocketIdentity,
    process: ProcessIdentity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Scope {
    pub root: PathBuf,
    pub session: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "adapter", rename_all = "snake_case")]
pub(super) enum Proof {
    Codex {
        session: String,
        thread: String,
        native_turn: String,
        website: bool,
    },
    Claude {
        thread: String,
        command: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
struct Request {
    proof: Proof,
    name: String,
    arguments: Value,
}

pub(super) fn definitions() -> Vec<Value> {
    [
        ("irich_list", "List the available tools for this connected i.rich dialogue.",
            json!({"type":"object","properties":{},"required":[],"additionalProperties":false})),
        ("irich_call", "Call a tool returned by irich_list.",
            json!({"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}},"required":["name","arguments"],"additionalProperties":false})),
        ("irich_tab", "Inspect and operate the selected shared tab. Requires a website turn.",
            json!({"type":"object","properties":{"type":{"enum":["snapshot","query","act"]},"payload":{"type":"object"}},"required":["type"],"additionalProperties":false})),
        ("irich_file", "Download an authorized Research export, or allocate, register and upload a calculation output. Register using the allocation ID. Upload requires the owner to request it from the website.",
            json!({"type":"object","properties":{"type":{"enum":["download","allocate","register","upload"]},"selection":{"type":"object"},"format":{"enum":["csv","jsonl","parquet"]},"allocation_id":{"type":"string"},"result_id":{"type":"string"},"title":{"type":"string"},"target":{"type":"object"},"expected_revision":{"type":"integer"},"mode":{"enum":["create","replace","append","upsert"]},"schema":{"type":"object"}},"required":["type"],"additionalProperties":false})),
    ].into_iter().map(|(name, description, input)| json!({"name":name,"description":description,"inputSchema":input})).collect()
}

pub(super) fn invoke(root: &Path, proof: Proof, name: &str, arguments: Value) -> Result<Value> {
    if !LOCAL_TOOLS.contains(&name) {
        return Err(unavailable());
    }
    let endpoint: Endpoint =
        journal::read_optional(&root.join(MANIFEST))?.ok_or_else(unavailable)?;
    let (mut stream, _) = endpoint.socket.connect(Some(&endpoint.process))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| unavailable())?;
    stream
        .set_read_timeout(Some(TIMEOUT + Duration::from_secs(5)))
        .map_err(|_| unavailable())?;
    send(
        &mut stream,
        &Request {
            proof,
            name: name.to_owned(),
            arguments,
        },
    )?;
    read(&mut BufReader::new(stream)).map_err(|_| unavailable())
}

pub(super) fn tool_error(code: &str) -> Value {
    json!({"error":{"code":code,"message": match code {
        "outcome_unknown" => "The operation did not return a receipt. Check its outcome before repeating it.",
        "turn_unattributed" => "The connected tool cannot verify a website turn for this request.",
        "tab_unavailable" => "No selected tab is available to this turn.",
        "stale_control" => "The selected tab changed before the operation completed.",
        "grant_changed" => "The connection grant changed.",
        "output_unavailable" => "The selected calculation output or upload authorization is unavailable.",
        _ => "Continue in the original terminal or reconnect the selected dialogue.",
    }}})
}

#[derive(Deserialize, Serialize)]
struct TurnIntent {
    turn: String,
    upload: bool,
}

pub(super) fn record_turn(root: &Path, session: &str, turn: &str, upload: bool) -> Result<()> {
    if !journal::valid_id(session) || !journal::valid_id(turn) {
        return Err(unavailable());
    }
    let dir = root.join("intent");
    journal::private_dir(&dir)?;
    journal::save(
        &dir.join(session),
        &TurnIntent {
            turn: turn.to_owned(),
            upload,
        },
    )
}

pub(super) fn clear_turn_intent(root: &Path, session: &str, turn: &str) -> Result<()> {
    if !journal::valid_id(session) || !journal::valid_id(turn) {
        return Err(unavailable());
    }
    let path = root.join("intent").join(session);
    let intent: Option<TurnIntent> = journal::read_optional(&path)?;
    if intent.is_some_and(|intent| intent.turn == turn) {
        fs::remove_file(path).map_err(|_| unavailable())?;
    }
    Ok(())
}

struct Waiting {
    address: Address,
    turn: Option<String>,
    expires: Instant,
    stream: UnixStream,
    frame_id: String,
    response: Response,
}

enum Response {
    Catalog,
    Tool {
        name: String,
    },
    Tab {
        id: String,
        route_generation: String,
        route_lost: bool,
    },
    Upload {
        output: OutputRef,
        file: fs::File,
    },
    Download {
        workspace: PathBuf,
        export: Option<Value>,
    },
}

#[derive(Clone, Deserialize)]
struct Tab {
    tab_id: String,
    route_generation: String,
}

pub(super) struct BridgeTools {
    listener: UnixListener,
    _runtime: tempfile::TempDir,
    manifest: PathBuf,
    state: super::config::StateDir,
    outputs: OutputRegistry,
    waiting: BTreeMap<String, Waiting>,
    catalogs: BTreeMap<String, (Address, BTreeSet<String>)>,
    tabs: BTreeMap<String, (Address, Tab)>,
    transfers: Vec<(Address, Option<String>, Arc<AtomicBool>)>,
    secret: String,
    client: reqwest::blocking::Client,
    target: url::Url,
}

impl BridgeTools {
    pub fn new(client: &BridgeClient<'_>, device: &DeviceIdentity) -> Result<Self> {
        let runtime = adapters::runtime_dir()?;
        let path = runtime.path().join("tools.sock");
        let listener = UnixListener::bind(&path).map_err(|_| unavailable())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|_| unavailable())?;
        listener.set_nonblocking(true).map_err(|_| unavailable())?;
        let manifest = client.state.root.join(MANIFEST);
        let outputs = OutputRegistry::open(&client.state.root)?;
        journal::save(
            &manifest,
            &Endpoint {
                socket: SocketIdentity::read(&path)?,
                process: ProcessIdentity::read(std::process::id())?,
            },
        )?;
        Ok(Self {
            listener,
            _runtime: runtime,
            manifest,
            state: client.state.clone(),
            outputs,
            waiting: BTreeMap::new(),
            catalogs: BTreeMap::new(),
            tabs: BTreeMap::new(),
            transfers: Vec::new(),
            secret: device.secret.clone(),
            client: client.http.clone(),
            target: client.profile.endpoint(&["api", "connected", "transfers"]),
        })
    }

    pub fn set_bindings(&mut self, bindings: &[RelayBinding]) {
        let valid = |address: &Address| bindings.iter().any(|binding| binding.address == *address);
        self.catalogs.retain(|_, (address, _)| valid(address));
        self.tabs.retain(|_, (address, _)| valid(address));
        self.waiting.retain(|_, wait| {
            let active = bindings
                .iter()
                .any(|b| b.address == wait.address && b.turn_id == wait.turn);
            if !active {
                let _ = send(&mut wait.stream, &tool_error("grant_changed"));
            }
            active
        });
        self.transfers.retain(|(address, turn, active)| {
            let retained = active.load(Ordering::Acquire)
                && bindings
                    .iter()
                    .any(|b| b.address == *address && b.turn_id == *turn);
            if !retained {
                active.store(false, Ordering::Release);
            }
            retained
        });
    }

    pub fn poll(
        &mut self,
        socket: &mut Connection,
        journal: &RelayJournal,
        bindings: &[RelayBinding],
    ) -> Result<()> {
        self.waiting.retain(|_, wait| {
            let timely = Instant::now() < wait.expires;
            if !timely {
                let _ = send(&mut wait.stream, &tool_error("outcome_unknown"));
            }
            timely
        });
        let Ok((stream, _)) = self.listener.accept() else {
            return Ok(());
        };
        let mut stream = configure_request_stream(stream)?;
        if self.waiting.len() >= 32 {
            let _ = send(&mut stream, &tool_error("outcome_unknown"));
            return Ok(());
        }
        let request = ProcessIdentity::peer(&stream).and_then(|peer| {
            let request: Request = read(&mut BufReader::new(&mut stream))?;
            let (binding, record) =
                journal.tool_scope(&self.state, bindings, &peer, &request.proof)?;
            self.plan(binding, &record, request)
        });
        match request {
            Ok(Plan::Immediate(value)) => {
                let _ = send(&mut stream, &value);
            }
            Ok(Plan::Relay { frame, response }) => {
                socket.send(&frame)?;
                self.wait_for(*frame, response, stream);
            }
            Err(error) => {
                let _ = send(&mut stream, &tool_error(error.code()));
            }
        }
        Ok(())
    }

    fn wait_for(&mut self, frame: Frame, response: Response, stream: UnixStream) {
        self.waiting.insert(
            frame
                .request_id
                .expect("RPC requests have a correlation ID"),
            Waiting {
                address: frame.address.expect("RPC requests have an address"),
                turn: frame.turn_id,
                stream,
                expires: Instant::now() + TIMEOUT,
                frame_id: frame.id,
                response,
            },
        );
    }

    fn plan(
        &mut self,
        binding: &RelayBinding,
        record: &super::journal::SessionRecord,
        request: Request,
    ) -> Result<Plan> {
        let key = &binding.address.session_id;
        if !request.arguments.is_object() {
            return Err(unavailable());
        }
        match request.name.as_str() {
            "irich_list" => rpc(binding, "tool_list", json!({}), Response::Catalog),
            "irich_call" => {
                let name = request.arguments["name"].as_str().ok_or_else(unavailable)?;
                let allowed = self.catalogs.get(key).is_some_and(|(address, names)| {
                    address == &binding.address && names.contains(name)
                });
                if !allowed || !request.arguments["arguments"].is_object() {
                    return Err(unavailable());
                }
                let tool = Response::Tool {
                    name: name.to_owned(),
                };
                rpc(binding, "tool_call", request.arguments, tool)
            }
            "irich_tab" => {
                let tab = self
                    .tabs
                    .get(key)
                    .filter(|(address, _)| address == &binding.address)
                    .map(|(_, tab)| tab)
                    .filter(|_| binding.turn_id.is_some())
                    .ok_or_else(tab_unavailable)?;
                let kind = request.arguments["type"]
                    .as_str()
                    .filter(|kind| matches!(*kind, "snapshot" | "query" | "act"))
                    .ok_or_else(unavailable)?;
                let mut payload = json!({"type":kind,"tab_id":tab.tab_id,"route_generation":tab.route_generation});
                if let Some(value) = request.arguments.get("payload") {
                    payload["payload"] = value.clone();
                }
                rpc(
                    binding,
                    "tab_request",
                    payload,
                    Response::Tab {
                        id: tab.tab_id.clone(),
                        route_generation: tab.route_generation.clone(),
                        route_lost: false,
                    },
                )
            }
            "irich_file" => self.file(binding, record, &request.arguments),
            _ => Err(unavailable()),
        }
    }

    fn file(
        &mut self,
        binding: &RelayBinding,
        record: &super::journal::SessionRecord,
        args: &Value,
    ) -> Result<Plan> {
        let turn = binding.turn_id.clone().ok_or_else(unavailable)?;
        let turn = TurnKey {
            chat: binding.address.chat_id.clone(),
            session: binding.address.session_id.clone(),
            generation: binding.address.generation.clone(),
            revision: binding.address.revision.clone(),
            turn,
        };
        if record.agent.mode == ProfileMode::IrichOnly {
            return Err(unavailable());
        }
        let workspace = &record.agent.workspace;
        match args["type"].as_str() {
            Some("allocate") => Ok(Plan::Immediate(self.outputs.allocate(
                &turn,
                workspace,
                args["format"].as_str().ok_or_else(unavailable)?,
            )?)),
            Some("register") => {
                let id = args["allocation_id"].as_str().ok_or_else(unavailable)?;
                let manifest = self.outputs.register_allocated(&turn, id)?;
                Ok(Plan::Immediate(manifest.metadata()))
            }
            Some("download")
                if binding
                    .permissions
                    .iter()
                    .any(|name| name == "research.export") =>
            {
                if !args["selection"].is_object() {
                    return Err(unavailable());
                }
                let selection = &args["selection"];
                let reference = &selection["reference"];
                let export = (selection["kind"] == "dataset"
                    && reference["kind"] == "dataset"
                    && reference["version"]["version"]
                        .as_u64()
                        .is_some_and(|version| version > 0)
                    && selection["columns"]
                        .as_array()
                        .is_some_and(|cols| !cols.is_empty()))
                .then(|| json!({"reference":reference,"columns":selection["columns"]}));
                rpc(
                    binding,
                    "transfer_request",
                    json!({"direction":"download","selection":selection}),
                    Response::Download {
                        workspace: workspace.clone(),
                        export,
                    },
                )
            }
            Some("upload")
                if ["datasets.read", "datasets.write"]
                    .iter()
                    .all(|need| binding.permissions.iter().any(|actual| actual == need)) =>
            {
                self.prepare_upload(binding, &turn, args)
            }
            _ => Err(unavailable()),
        }
    }

    fn prepare_upload(&self, binding: &RelayBinding, turn: &TurnKey, args: &Value) -> Result<Plan> {
        let intent: Option<TurnIntent> =
            journal::read_optional(&self.state.root.join("intent").join(&turn.session))?;
        let consent = intent.is_some_and(|intent| intent.turn == turn.turn && intent.upload);
        let title = args["title"]
            .as_str()
            .filter(|title| {
                !title.trim().is_empty()
                    && title.len() <= 128
                    && !title.chars().any(char::is_control)
            })
            .ok_or_else(unavailable)?;
        let (output, file) =
            self.outputs
                .authorize_upload(turn, consent, args["result_id"].as_str())?;
        // Only one permit request for a result can be in flight. A
        // rejected, expired or revoked request drops its reservation.
        if self.waiting.values().any(|entry| {
            matches!(&entry.response,
                    Response::Upload { output: pending, .. } if pending.same_result(&output))
        }) {
            return Err(unavailable());
        }
        let mut payload = output.metadata();
        if let Some(exports) = self.outputs.provenance_for(&output) {
            payload["provenance"] = json!({"source":"Local calculation","exports":exports});
        }
        payload["direction"] = json!("upload");
        payload["title"] = json!(title);
        payload["expected_revision"] = args.get("expected_revision").cloned().unwrap_or(json!(0));
        payload["mode"] = args.get("mode").cloned().unwrap_or(json!("create"));
        for field in ["target", "schema"] {
            if let Some(value) = args.get(field) {
                payload[field] = value.clone();
            }
        }
        rpc(
            binding,
            "transfer_request",
            payload,
            Response::Upload { output, file },
        )
    }

    pub fn receive(&mut self, frame: Frame, bindings: &[RelayBinding]) {
        let Some(address) = frame.address.as_ref() else {
            return;
        };
        let Some(binding) = bindings.iter().find(|binding| binding.address == *address) else {
            return;
        };
        if matches!(
            frame.kind.as_str(),
            "tab_binding" | "tab_route" | "tab_unbind"
        ) {
            self.tab(&frame, address);
            return;
        }
        let Some(request_id) = &frame.request_id else {
            return;
        };
        let Some(wait) = self.waiting.get(request_id) else {
            return;
        };
        if wait.address != *address || wait.turn != frame.turn_id || wait.turn != binding.turn_id {
            return;
        }
        let expected = match &wait.response {
            Response::Catalog => "tool_catalog",
            Response::Tool { .. } => "tool_result",
            Response::Tab { .. } => "tab_reply",
            Response::Upload { .. } | Response::Download { .. } => "transfer_permit",
        };
        if frame.kind != expected && (frame.kind != "error" || frame.id != wait.frame_id) {
            return;
        }
        let mut tab_receipt = None;
        if let Response::Tab {
            id,
            route_generation,
            route_lost,
        } = &wait.response
        {
            if Instant::now() >= wait.expires {
                return;
            }
            if frame.kind == "error" {
                if *route_lost
                    && !matches!(
                        frame.payload["code"].as_str(),
                        Some("outcome_unknown" | "stale_control" | "tab_unavailable")
                    )
                {
                    return;
                }
            } else {
                if frame.payload["tab_id"] != *id
                    || frame.payload["route_generation"] != *route_generation
                {
                    return;
                }
                if frame.payload["error"]["code"] == "stale_control" {
                    tab_receipt = sanitized_tab_receipt(&frame.payload);
                    if tab_receipt.is_none() {
                        return;
                    }
                } else if *route_lost {
                    return;
                }
            }
        }
        let mut wait = self.waiting.remove(request_id).expect("verified RPC");
        if let Some(receipt) = tab_receipt {
            let _ = send(&mut wait.stream, &receipt);
        } else if frame.kind == "error" {
            let code = frame.payload["code"].as_str().unwrap_or("outcome_unknown");
            let _ = send(&mut wait.stream, &tool_error(code));
        } else {
            self.deliver(wait, frame);
        }
    }

    fn deliver(&mut self, wait: Waiting, frame: Frame) {
        let mut stream = wait.stream;
        match wait.response {
            Response::Catalog => {
                let Some(tools) = frame.payload["tools"].as_array() else {
                    let _ = send(&mut stream, &tool_error("outcome_unknown"));
                    return;
                };
                let names = tools
                    .iter()
                    .filter_map(|tool| tool["name"].as_str())
                    .filter(|name| {
                        !name.is_empty()
                            && name.len() <= 128
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    })
                    .map(str::to_owned)
                    .collect();
                self.catalogs
                    .insert(wait.address.session_id.clone(), (wait.address, names));
                let _ = send(&mut stream, &frame.payload);
            }
            Response::Tool { name } => {
                if let Some(turn) = &wait.turn {
                    let result = &frame.payload["result"];
                    let _ = match name.as_str() {
                        "create_board" | "update_board" | "fork_board" => remember_link(
                            &self.state.root,
                            &wait.address,
                            turn,
                            "board",
                            &result["board_id"],
                            &result["version"],
                        ),
                        "create_list" | "update_list" | "fork_list" => remember_link(
                            &self.state.root,
                            &wait.address,
                            turn,
                            "list",
                            &result["list_id"],
                            &result["version"],
                        ),
                        _ => Ok(()),
                    };
                }
                let _ = send(&mut stream, &frame.payload);
            }
            Response::Tab { .. } => {
                let _ = send(&mut stream, &frame.payload);
            }
            transfer => {
                let Ok(permit) = frame.data::<Permit>() else {
                    let _ = send(&mut stream, &tool_error("outcome_unknown"));
                    return;
                };
                if let Response::Upload { output, .. } = &transfer
                    && let Err(error) = permit
                        .check_upload(output)
                        .and_then(|()| self.outputs.start_upload(output))
                {
                    let _ = send(&mut stream, &tool_error(error.code()));
                    return;
                }
                let active = Arc::new(AtomicBool::new(true));
                self.transfers
                    .retain(|(_, _, permit)| permit.load(Ordering::Acquire));
                self.transfers
                    .push((wait.address.clone(), wait.turn.clone(), active.clone()));
                let http = self.client.clone();
                let target = self.target.clone();
                let secret = self.secret.clone();
                let root = self.state.root.clone();
                let scope = wait.address.clone();
                let turn = wait.turn.clone();
                thread::spawn(move || {
                    if !active.load(Ordering::Acquire) {
                        return;
                    }
                    let result = match transfer {
                        Response::Upload { output, file } => permit
                            .upload(&http, target, &secret, output, file)
                            .inspect(|value| {
                                if active.load(Ordering::Acquire)
                                    && let Some(turn) = &turn
                                {
                                    let _ = remember_link(
                                        &root,
                                        &scope,
                                        turn,
                                        "dataset",
                                        &value["dataset"]["id"],
                                        &value["dataset"]["version"],
                                    );
                                }
                            }),
                        Response::Download { workspace, export } => permit
                            .download(&http, target, &secret, &workspace)
                            .inspect(|_| {
                                if active.load(Ordering::Acquire)
                                    && let Some(turn) = &turn
                                    && let Some(export) = export
                                {
                                    let _ = remember_export(&root, &scope.session_id, turn, export);
                                }
                            }),
                        _ => unreachable!(),
                    };
                    let value = if active.swap(false, Ordering::AcqRel) {
                        result.unwrap_or_else(|error| tool_error(error.code()))
                    } else {
                        tool_error("grant_changed")
                    };
                    let _ = send(&mut stream, &value);
                });
            }
        }
    }

    fn tab(&mut self, frame: &Frame, address: &Address) {
        if frame.kind == "tab_binding" {
            if let Ok(tab) = frame.data::<Tab>() {
                self.tabs
                    .insert(address.session_id.clone(), (address.clone(), tab));
            }
        } else if let Some((recorded, tab)) = self.tabs.get_mut(&address.session_id)
            && recorded == address
            && frame.payload["tab_id"] == tab.tab_id
        {
            if frame.kind == "tab_unbind" {
                self.tabs.remove(&address.session_id);
            } else if let Some(route) = frame.payload["route_generation"].as_str() {
                tab.route_generation = route.to_owned();
            }
        }
        let active = self.tabs.get(&address.session_id);
        for waiting in self.waiting.values_mut() {
            if waiting.address == *address
                && let Response::Tab {
                    id,
                    route_generation,
                    route_lost,
                } = &mut waiting.response
                && !active.is_some_and(|(scope, tab)| {
                    scope == address
                        && tab.tab_id == *id
                        && tab.route_generation == *route_generation
                })
            {
                // Keep only the pending correlation until the relay's terminal
                // receipt or the existing timeout. A later rebind cannot revive it.
                *route_lost = true;
            }
        }
    }
}

fn sanitized_tab_receipt(payload: &Value) -> Option<Value> {
    if payload["ok"] != false {
        return None;
    }
    let mut receipt = tool_error("stale_control");
    receipt["ok"] = json!(false);
    receipt["tab_id"] = payload["tab_id"].clone();
    receipt["route_generation"] = payload["route_generation"].clone();
    if let Some(steps) = payload.get("completed_steps") {
        let steps: Vec<u32> = serde_json::from_value(steps.clone()).ok()?;
        if steps.len() > 40
            || steps.iter().any(|step| *step >= 40)
            || steps.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        receipt["completed_steps"] = json!(steps);
    }
    Some(receipt)
}

impl Drop for BridgeTools {
    fn drop(&mut self) {
        for (_, _, active) in &self.transfers {
            active.store(false, Ordering::Release);
        }
        let _ = fs::remove_file(&self.manifest);
    }
}

enum Plan {
    Immediate(Value),
    Relay {
        frame: Box<Frame>,
        response: Response,
    },
}

fn rpc(binding: &RelayBinding, kind: &str, payload: Value, response: Response) -> Result<Plan> {
    let request_id = journal::random_id()?;
    let frame = addressed(
        &binding.address,
        binding.turn_id.as_deref(),
        Some(&request_id),
        kind,
        payload,
    )?;
    Ok(Plan::Relay {
        frame: Box::new(frame),
        response,
    })
}

fn configure_request_stream(stream: UnixStream) -> Result<UnixStream> {
    // On macOS accept inherits the listener's nonblocking flag.
    stream.set_nonblocking(false).map_err(|_| unavailable())?;
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .map_err(|_| unavailable())?;
    stream
        .set_write_timeout(Some(Duration::from_millis(300)))
        .map_err(|_| unavailable())?;
    Ok(stream)
}

fn read<T: DeserializeOwned>(reader: &mut impl BufRead) -> Result<T> {
    let mut bytes = Vec::new();
    reader
        .take(LOCAL_LIMIT + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| unavailable())?;
    if bytes.len() as u64 > LOCAL_LIMIT || bytes.last() != Some(&b'\n') {
        return Err(unavailable());
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable())
}

fn send(writer: &mut impl Write, frame: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(frame).map_err(|_| unavailable())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > LOCAL_LIMIT {
        return Err(unavailable());
    }
    writer.write_all(&bytes).map_err(|_| unavailable())
}

pub(super) fn connected(root: &Path) -> bool {
    journal::read_optional::<Endpoint>(&root.join(MANIFEST))
        .ok()
        .flatten()
        .is_some_and(|endpoint| endpoint.process.is_live())
}

pub(super) fn unavailable() -> Error {
    Error::new(
        6,
        "source_unavailable",
        "The selected local conversation is unavailable.",
    )
}

fn tab_unavailable() -> Error {
    Error::new(
        6,
        "tab_unavailable",
        "No selected tab is available to this turn.",
    )
}

impl RelayJournal {
    fn tool_scope<'a>(
        &self,
        state: &super::config::StateDir,
        bindings: &'a [RelayBinding],
        peer: &ProcessIdentity,
        proof: &Proof,
    ) -> Result<(&'a RelayBinding, super::journal::SessionRecord)> {
        for binding in bindings {
            let Some(record) = self.scoped_record(state, binding) else {
                continue;
            };
            if binding
                .turn_id
                .as_deref()
                .is_some_and(|turn| !self.current_turn_revision(turn, &binding.address))
            {
                continue;
            }
            if record.stage != Stage::Ready || !state.agent_is_current(&record.agent) {
                continue;
            }
            let Some(source) = &record.source else {
                continue;
            };
            if !source.process.is_live() {
                continue;
            }
            let pending = record
                .pending
                .as_ref()
                .filter(|pending| pending.stage != super::journal::CommandStage::OutcomeUnknown);
            let valid = match proof {
                Proof::Codex {
                    session,
                    thread,
                    native_turn,
                    website,
                } if record.agent.harness == Harness::Codex => {
                    session == &binding.address.session_id
                        && thread == &source.thread_id
                        && record
                            .control
                            .as_ref()
                            .is_some_and(|control| &control.process == peer)
                        && match (website, pending, &binding.turn_id) {
                            (true, Some(pending), Some(turn)) => {
                                &pending.turn_id == turn
                                    && pending.harness_turn_id.as_ref() == Some(native_turn)
                            }
                            (false, None, None) => true,
                            _ => false,
                        }
                }
                Proof::Claude { thread, command }
                    if record.agent.harness == Harness::ClaudeCode =>
                {
                    thread == &source.thread_id
                        && &source.process == peer
                        && match (command, pending, &binding.turn_id) {
                            (Some(command), Some(active), Some(turn)) => {
                                &active.id == command && &active.turn_id == turn
                            }
                            (None, None, None) => true,
                            _ => false,
                        }
                }
                _ => false,
            };
            if valid {
                return Ok((binding, record));
            }
        }
        Err(unavailable())
    }
}

fn append_metadata(
    root: &Path,
    directory: &str,
    session: &str,
    turn: &str,
    value: Value,
) -> Result<()> {
    if !journal::valid_id(session) || !journal::valid_id(turn) {
        return Err(unavailable());
    }
    let dir = root.join(directory);
    journal::private_dir(&dir)?;
    let _lock = journal::lock(&dir.join("write.lock"))?;
    let path = dir.join(super::delivery::command_key(session, turn));
    let mut entries: Vec<Value> = journal::read_optional(&path)?.unwrap_or_default();
    if entries.len() < 16 && !entries.contains(&value) {
        entries.push(value);
        journal::save(&path, &entries)?;
    }
    Ok(())
}

fn remember_export(root: &Path, session: &str, turn: &str, export: Value) -> Result<()> {
    append_metadata(root, "export-evidence", session, turn, export)
}

fn remember_link(
    root: &Path,
    address: &Address,
    turn: &str,
    kind: &str,
    id: &Value,
    version: &Value,
) -> Result<()> {
    let id = id
        .as_str()
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .ok_or_else(unavailable)?;
    let (prefix, title) = match kind {
        "board" => ("/b/", "Board"),
        "list" => ("/l/", "List"),
        "dataset" => ("/research/d/", "Dataset"),
        _ => return Err(unavailable()),
    };
    let mut href = format!("{prefix}{id}");
    if let Some(version) = version
        .as_u64()
        .filter(|version| *version > 0 && u32::try_from(*version).is_ok())
    {
        href.push_str(&format!("?v={version}"));
    }
    append_metadata(
        root,
        "turn-links",
        &address.session_id,
        turn,
        json!({
            "address":address,"link":{"kind":kind,"title":title,"href":href}
        }),
    )
}

pub(super) fn result_links(root: &Path, address: &Address, turn: &str) -> Result<Vec<Value>> {
    if !journal::valid_id(turn) {
        return Err(unavailable());
    }
    let entries: Vec<Value> = journal::read_optional(
        &root
            .join("turn-links")
            .join(super::delivery::command_key(&address.session_id, turn)),
    )?
    .unwrap_or_default();
    let expected = serde_json::to_value(address).map_err(|_| unavailable())?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry["address"] == expected)
        .map(|entry| entry["link"].clone())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Profile;
    use std::net::TcpListener;

    #[test]
    fn accepted_tool_stream_waits_for_the_request_frame() {
        let runtime = adapters::runtime_dir().unwrap();
        let path = runtime.path().join("tools.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let stream = configure_request_stream(accepted).unwrap();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            send(&mut client, &json!({"name":"irich_list"})).unwrap();
        });
        let mut reader = BufReader::new(stream);
        let request = read::<Value>(&mut reader);
        writer.join().unwrap();
        assert_eq!(request.unwrap(), json!({"name":"irich_list"}));
    }

    fn reserve(
        tools: &mut BridgeTools,
        binding: &RelayBinding,
        key: &TurnKey,
    ) -> (Frame, UnixStream) {
        let Plan::Relay { frame, response } = tools
            .prepare_upload(binding, key, &json!({"title":"Test"}))
            .unwrap()
        else {
            panic!("upload must request a permit")
        };
        let (model, broker) = UnixStream::pair().unwrap();
        model
            .set_read_timeout(Some(Duration::from_secs(6)))
            .unwrap();
        tools.wait_for((*frame).clone(), response, broker);
        (*frame, model)
    }

    fn permit(binding: &RelayBinding, request: &Frame) -> Frame {
        addressed(
            &binding.address,
            binding.turn_id.as_deref(),
            request.request_id.as_deref(),
            "transfer_permit",
            json!({
                "direction":"upload", "permit":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio",
                "expires_in_seconds":30, "max_bytes":"1024"
            }),
        )
        .unwrap()
    }

    #[test]
    fn stale_tab_waits_for_the_matching_safe_terminal_receipt() {
        let evidence = tempfile::tempdir().unwrap();
        let profile = Profile::fixture("http://127.0.0.1", evidence.path().to_owned());
        let state = crate::bridge::config::StateDir::open(&profile).unwrap();
        let device = DeviceIdentity {
            id: journal::random_id().unwrap(),
            secret: "test-bearer".to_owned(),
        };
        let client = BridgeClient::new(&profile, &state, None).unwrap();
        let mut bridge = BridgeTools::new(&client, &device).unwrap();
        let fixtures: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let binding: RelayBinding =
            serde_json::from_value(fixtures["bridge_welcome"]["payload"]["bindings"][0].clone())
                .unwrap();
        let bindings = std::slice::from_ref(&binding);
        let fixture =
            |name: &str| -> Frame { serde_json::from_value(fixtures[name].clone()).unwrap() };
        for transition in ["tab_route", "tab_unbind"] {
            bridge.receive(fixture("tab_binding"), bindings);
            let mut request = fixture("tab_request");
            request.payload["type"] = json!("act");
            request.payload["payload"] = json!({"steps":[{}]});
            let (model, broker) = UnixStream::pair().unwrap();
            model
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            bridge.wait_for(
                request.clone(),
                Response::Tab {
                    id: request.payload["tab_id"].as_str().unwrap().to_owned(),
                    route_generation: "1".to_owned(),
                    route_lost: false,
                },
                broker,
            );
            bridge.receive(fixture(transition), bindings);
            bridge.receive(fixture("tab_binding"), bindings);
            bridge.receive(fixture("tab_reply"), bindings);

            let reply = if transition == "tab_route" {
                let mut receipt = fixture("tab_failure");
                receipt.payload["error"]["message"] = json!("viewer-secret");
                receipt
            } else {
                Frame {
                    kind: "error".to_owned(),
                    payload: json!({"code":"outcome_unknown","message":"viewer-secret"}),
                    ..request.clone()
                }
            };
            let mut unrelated = reply.clone();
            unrelated.turn_id = Some(journal::random_id().unwrap());
            bridge.receive(unrelated, bindings);
            if transition == "tab_unbind" {
                let mut unrelated = reply.clone();
                unrelated.id = journal::random_id().unwrap();
                unrelated.payload["code"] = json!("tab_unavailable");
                bridge.receive(unrelated, bindings);
            }
            bridge.receive(reply, bindings);

            let receipt: Value = read(&mut BufReader::new(model)).unwrap();
            assert!(receipt.get("result").is_none(), "{receipt}");
            assert!(!receipt.to_string().contains("viewer-secret"), "{receipt}");
            if transition == "tab_route" {
                assert_eq!(receipt["error"]["code"], "stale_control");
                assert_eq!(receipt["completed_steps"], json!([0]));
            } else {
                assert_eq!(receipt["error"]["code"], "outcome_unknown");
            }
        }
    }

    #[test]
    fn rejected_permits_release_the_output_but_a_lost_http_receipt_does_not() {
        let evidence = tempfile::tempdir().unwrap();
        let origin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let profile = Profile::fixture(
            &format!("http://{}", origin.local_addr().unwrap()),
            evidence.path().to_owned(),
        );
        let state = crate::bridge::config::StateDir::open(&profile).unwrap();
        let identity = DeviceIdentity {
            id: journal::random_id().unwrap(),
            secret: "test-bearer".to_owned(),
        };
        let client = BridgeClient::new(&profile, &state, None).unwrap();
        let mut bridge = BridgeTools::new(&client, &identity).unwrap();
        let examples: Value =
            serde_json::from_str(include_str!("../../contracts/connected/examples.json")).unwrap();
        let mut binding: RelayBinding =
            serde_json::from_value(examples["bridge_welcome"]["payload"]["bindings"][0].clone())
                .unwrap();
        binding.permissions = vec!["datasets.read".to_owned(), "datasets.write".to_owned()];
        let key = TurnKey {
            chat: binding.address.chat_id.clone(),
            session: binding.address.session_id.clone(),
            generation: binding.address.generation.clone(),
            revision: binding.address.revision.clone(),
            turn: binding.turn_id.clone().unwrap(),
        };
        record_turn(&state.root, &key.session, &key.turn, true).unwrap();
        let register = |tools: &mut BridgeTools| {
            let allocated = tools
                .outputs
                .allocate(&key, evidence.path(), "csv")
                .unwrap();
            fs::write(
                allocated["path"].as_str().unwrap(),
                b"asset,price\nSOL,100\n",
            )
            .unwrap();
            tools
                .outputs
                .register_allocated(&key, allocated["allocation_id"].as_str().unwrap())
                .unwrap()
        };
        let first = register(&mut bridge);
        let (refused, model) = reserve(&mut bridge, &binding, &key);
        assert!(
            bridge
                .prepare_upload(&binding, &key, &json!({"title":"Duplicate"}))
                .is_err()
        );
        let mut foreign = binding.clone();
        foreign.address.chat_id = journal::random_id().unwrap();
        bridge.receive(permit(&foreign, &refused), std::slice::from_ref(&binding));
        assert!(
            bridge
                .waiting
                .contains_key(refused.request_id.as_ref().unwrap())
        );
        let foreign_key = TurnKey {
            chat: foreign.address.chat_id,
            ..key.clone()
        };
        assert!(bridge.outputs.open_verified(&foreign_key, &first).is_err());
        let mut rejection = addressed(
            &binding.address,
            binding.turn_id.as_deref(),
            refused.request_id.as_deref(),
            "error",
            json!({"code":"invalid_request","message":"Invalid import preflight"}),
        )
        .unwrap();
        rejection.id = refused.id;
        bridge.receive(rejection, std::slice::from_ref(&binding));
        assert_eq!(
            read::<Value>(&mut BufReader::new(model)).unwrap()["error"]["code"],
            "invalid_request"
        );

        let (retry, model) = reserve(&mut bridge, &binding, &key);
        assert_ne!(refused.request_id, retry.request_id);
        let http = thread::spawn(move || {
            let (socket, _) = origin.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = BufReader::new(socket);
            let mut first = String::new();
            request.read_line(&mut first).unwrap();
            assert!(first.starts_with("POST /api/connected/transfers HTTP/1.1"));
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                request.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                assert!(!line.is_empty());
                headers.push_str(&line.to_ascii_lowercase());
            }
            assert!(headers.contains("authorization: bearer test-bearer"));
            assert!(
                headers.contains("x-irich-transfer: kioqkioqkioqkioqkioqkioqkioqkioqkioqkioqkio")
            );
            let mut body = [0u8; 20];
            request.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"asset,price\nSOL,100\n");
            // Close after reading the body to simulate losing its receipt.
        });
        bridge.receive(permit(&binding, &retry), std::slice::from_ref(&binding));
        assert_eq!(
            read::<Value>(&mut BufReader::new(model)).unwrap()["error"]["code"],
            "outcome_unknown"
        );
        http.join().unwrap();
        drop(bridge);

        let mut bridge = BridgeTools::new(&client, &identity).unwrap();
        assert!(
            bridge
                .prepare_upload(&binding, &key, &json!({"title":"Already attempted"}))
                .is_err()
        );
        let second = register(&mut bridge);
        let (revoked, model) = reserve(&mut bridge, &binding, &key);
        bridge.set_bindings(&[]);
        assert_eq!(
            read::<Value>(&mut BufReader::new(model)).unwrap()["error"]["code"],
            "grant_changed"
        );
        bridge.receive(permit(&binding, &revoked), &[]);
        assert!(
            bridge
                .outputs
                .authorize_upload(&key, true, second.metadata()["result_id"].as_str())
                .is_ok()
        );
        let revised = TurnKey {
            revision: "2".to_owned(),
            ..key
        };
        assert!(
            bridge
                .outputs
                .authorize_upload(&revised, true, None)
                .is_err()
        );
    }
}
