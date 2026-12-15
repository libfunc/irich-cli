mod dispatch;

use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use reqwest::{StatusCode, blocking::Client, header::HeaderValue};
use rustls_platform_verifier::ConfigVerifierExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tungstenite::{
    Connector, Error as SocketError, HandshakeError, Message, WebSocket, client::IntoClientRequest,
    client_tls_with_config, protocol::WebSocketConfig, stream::MaybeTlsStream,
};

use super::{
    config::StateDir,
    journal,
    pair::{self, DeviceIdentity},
};
use crate::{
    api::{Error, Result, http_client},
    auth::Profile,
    check_interrupt,
};

pub(super) const CHAT_LIMIT: usize = 1024 * 1024;
pub(super) const RPC_LIMIT: usize = 2 * 1024 * 1024 + 4096;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Address {
    pub chat_id: String,
    pub session_id: String,
    pub generation: String,
    pub revision: String,
}

impl Address {
    pub fn valid(&self) -> bool {
        journal::valid_id(&self.chat_id)
            && journal::valid_id(&self.session_id)
            && counter(&self.generation).is_some()
            && counter(&self.revision).is_some()
    }
}

pub(super) fn counter(value: &str) -> Option<u64> {
    let number: u64 = value.parse().ok()?;
    (number != 0 && number.to_string() == value).then_some(number)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Frame {
    pub major: u16,
    pub minor: u16,
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub payload: Value,
}

impl Frame {
    pub fn new(kind: &str, payload: Value) -> Result<Self> {
        Ok(Self {
            major: pair::MAJOR,
            minor: pair::MINOR,
            id: journal::random_id()?,
            kind: kind.to_owned(),
            address: None,
            turn_id: None,
            request_id: None,
            payload,
        })
    }

    pub fn data<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_value(self.payload.clone()).map_err(|_| invalid_frame())
    }

    fn limit(&self) -> usize {
        match self.kind.as_str() {
            "tool_list" | "tool_catalog" | "tool_call" | "tool_result" => RPC_LIMIT,
            _ => CHAT_LIMIT,
        }
    }

    fn valid(&self) -> bool {
        self.major == pair::MAJOR
            && self.minor == pair::MINOR
            && journal::valid_id(&self.id)
            && self.address.as_ref().is_none_or(Address::valid)
            && self.turn_id.as_deref().is_none_or(journal::valid_id)
            && self.request_id.as_deref().is_none_or(journal::valid_id)
            && self.payload.is_object()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct RelayBinding {
    #[serde(flatten)]
    pub address: Address,
    pub agent_id: String,
    pub source_id: String,
    pub history_generation: String,
    pub seq: String,
    pub status: String,
    pub permissions: Vec<String>,
    pub turn_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Pending {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub address: Address,
    pub source_id: String,
    pub turn_id: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Welcome {
    pub bindings: Vec<RelayBinding>,
    pub pending: Vec<Pending>,
}

pub(super) struct BridgeClient<'a> {
    pub profile: &'a Profile,
    pub state: &'a StateDir,
    pub http: Client,
    ca_cert: Option<&'a Path>,
    #[cfg(debug_assertions)]
    fixture: bool,
}

impl<'a> BridgeClient<'a> {
    pub fn new(
        profile: &'a Profile,
        state: &'a StateDir,
        ca_cert: Option<&'a Path>,
    ) -> Result<Self> {
        #[cfg(debug_assertions)]
        let fixture = pair::fixture_enabled(profile)?;
        #[cfg(debug_assertions)]
        let http = if fixture {
            let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            crate::api::build_http_client(
                Client::builder().no_proxy().resolve("localhost", loopback),
                ca_cert,
            )?
        } else {
            http_client(ca_cert)?
        };
        #[cfg(not(debug_assertions))]
        let http = http_client(ca_cert)?;
        Ok(Self {
            profile,
            state,
            http,
            ca_cert,
            #[cfg(debug_assertions)]
            fixture,
        })
    }

    pub fn pair(
        &self,
        label: &str,
        expected_account: Option<&str>,
    ) -> Result<(DeviceIdentity, String)> {
        pair::pair(&self.http, self.profile, label, expected_account)
    }

    pub fn run(&self, identity: DeviceIdentity) -> Result<()> {
        let mut state = super::delivery::RelayJournal::open(self.state, &identity.id)?;
        let mut delay = Duration::from_secs(1);
        loop {
            check_interrupt()?;
            match self.connection(&identity) {
                Ok(mut connection) => {
                    delay = Duration::from_secs(1);
                    if let Err(error) =
                        dispatch::drive(self, &identity, &mut state, &mut connection)
                        && !error.is_transient_bridge()
                    {
                        if error.is_bridge_revoked() {
                            state.revoke(self.state, &identity.id);
                        }
                        return Err(error);
                    }
                }
                Err(error) if error.is_transient_bridge() => {}
                Err(error) => {
                    if error.is_bridge_revoked() {
                        state.revoke(self.state, &identity.id);
                    }
                    return Err(error);
                }
            }
            let deadline = Instant::now() + delay;
            while Instant::now() < deadline {
                check_interrupt()?;
                thread::sleep(Duration::from_millis(100));
            }
            delay = (delay * 2).min(Duration::from_secs(20));
        }
    }

    fn connection(&self, identity: &DeviceIdentity) -> Result<Connection> {
        let mut url = self.profile.endpoint(&["api", "connected", "bridge"]);
        let tls = url.scheme() == "https";
        let port = url.port_or_known_default().ok_or_else(invalid_frame)?;
        let host = url
            .host_str()
            .ok_or_else(invalid_frame)?
            .trim_matches(['[', ']']);
        #[cfg(debug_assertions)]
        let host = if self.fixture { "127.0.0.1" } else { host };
        let stream = (host, port)
            .to_socket_addrs()
            .map_err(|_| transport())?
            .find_map(|addr| TcpStream::connect_timeout(&addr, HELLO_TIMEOUT).ok())
            .ok_or_else(transport)?;
        stream
            .set_read_timeout(Some(HELLO_TIMEOUT))
            .map_err(|_| transport())?;
        stream
            .set_write_timeout(Some(HELLO_TIMEOUT))
            .map_err(|_| transport())?;
        let timing = stream.try_clone().map_err(|_| transport())?;
        url.set_scheme(if tls { "wss" } else { "ws" })
            .map_err(|_| invalid_frame())?;
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| invalid_frame())?;
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", identity.secret))
            .map_err(|_| invalid_frame())?;
        bearer.set_sensitive(true);
        request.headers_mut().insert("Authorization", bearer);
        let connector = if tls && self.ca_cert.is_none() {
            let config = rustls::ClientConfig::with_platform_verifier().map_err(|_| transport())?;
            Some(Connector::Rustls(Arc::new(config)))
        } else if tls {
            // Explicit additional trust is also applied to the socket handshake.
            let mut roots = rustls::RootCertStore::empty();
            for root in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(root);
            }
            let file =
                std::fs::File::open(self.ca_cert.expect("explicit CA")).map_err(|_| transport())?;
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for cert in CertificateDer::pem_reader_iter(io::BufReader::new(file)) {
                roots
                    .add(cert.map_err(|_| invalid_frame())?)
                    .map_err(|_| invalid_frame())?;
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid_frame())?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Some(Connector::Rustls(Arc::new(config)))
        } else {
            Some(Connector::Plain)
        };
        let config = WebSocketConfig::default()
            .max_frame_size(Some(RPC_LIMIT))
            .max_message_size(Some(RPC_LIMIT))
            .max_write_buffer_size(2 * RPC_LIMIT);
        let (socket, _) = client_tls_with_config(request, stream, Some(config), connector)
            .map_err(|error| match error {
                HandshakeError::Failure(SocketError::Http(response)) => {
                    let body = response
                        .body()
                        .as_ref()
                        .and_then(|body| serde_json::from_slice::<Value>(body).ok());
                    if body.is_some_and(|body| body["code"] == "connected_disabled") {
                        return error_code("connected_disabled");
                    }
                    server_status(response.status())
                }
                _ => transport(),
            })?;
        timing
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| transport())?;
        timing
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| transport())?;
        Ok(Connection {
            socket,
            ping: Instant::now(),
            seen: Instant::now(),
        })
    }
}

pub(super) struct Connection {
    socket: Socket,
    ping: Instant,
    seen: Instant,
}

impl Connection {
    pub fn send(&mut self, frame: &Frame) -> Result<()> {
        let text = serde_json::to_string(frame).map_err(|_| invalid_frame())?;
        if !frame.valid() || text.len() > frame.limit() {
            return Err(invalid_frame());
        }
        self.socket
            .send(Message::Text(text.into()))
            .map_err(|_| transport())
    }

    pub fn initial(&mut self, expected: &str) -> Result<Frame> {
        let deadline = Instant::now() + HELLO_TIMEOUT;
        while Instant::now() < deadline {
            check_interrupt()?;
            if let Some(frame) = self.read()? {
                if frame.kind == "error" {
                    return Err(server_error(&frame));
                }
                if frame.kind == expected
                    && frame.address.is_none()
                    && frame.request_id.is_none()
                    && frame.turn_id.is_none()
                {
                    return Ok(frame);
                }
                return Err(invalid_frame());
            }
        }
        Err(transport())
    }

    pub fn read(&mut self) -> Result<Option<Frame>> {
        let now = Instant::now();
        if now.duration_since(self.seen) >= IDLE_TIMEOUT {
            return Err(transport());
        }
        if now.duration_since(self.ping) >= HEARTBEAT {
            self.socket
                .send(Message::Ping(Vec::new().into()))
                .map_err(|_| transport())?;
            self.ping = now;
        }
        match self.socket.read() {
            Ok(Message::Text(text)) => {
                self.seen = Instant::now();
                let frame: Frame =
                    serde_json::from_str(text.as_str()).map_err(|_| invalid_frame())?;
                if !frame.valid() || text.len() > frame.limit() {
                    return Err(invalid_frame());
                }
                Ok(Some(frame))
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => {
                self.seen = Instant::now();
                self.socket.flush().map_err(|_| transport())?;
                Ok(None)
            }
            Ok(Message::Close(reason)) => {
                let reason = reason
                    .as_ref()
                    .map(|frame| frame.reason.as_str())
                    .unwrap_or_default();
                Err(match reason {
                    "device_credential_unavailable" | "connected_disabled" | "upgrade_required" => {
                        error_code(reason)
                    }
                    _ => transport(),
                })
            }
            Ok(_) => Err(invalid_frame()),
            Err(SocketError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(_) => Err(transport()),
        }
    }
}

pub(super) fn server_error(frame: &Frame) -> Error {
    error_code(frame.payload["code"].as_str().unwrap_or_default())
}

fn error_code(code: &str) -> Error {
    match code {
        "upgrade_required" => Error::new(
            3,
            "upgrade_required",
            "The server uses an unsupported Connected Agents protocol.",
        ),
        "device_revoked"
        | "access_revoked"
        | "device_unauthorized"
        | "device_credential_unavailable" => {
            Error::new(3, "device_revoked", "This device is no longer authorized.")
        }
        "feature_disabled" | "connected_disabled" | "disabled" => Error::new(
            3,
            "connected_disabled",
            "Connected Agents is disabled at this origin.",
        ),
        _ => Error::new(
            6,
            "relay_rejected",
            "The relay rejected a Connected Agents operation.",
        ),
    }
}

fn server_status(status: StatusCode) -> Error {
    match status {
        StatusCode::UNAUTHORIZED => {
            Error::new(3, "device_revoked", "This device is no longer authorized.")
        }
        StatusCode::NOT_FOUND | StatusCode::GONE => Error::new(
            3,
            "connected_disabled",
            "Connected Agents is disabled at this origin.",
        ),
        StatusCode::FORBIDDEN => Error::new(
            3,
            "relay_denied",
            "The origin denied this bridge connection.",
        ),
        _ => transport(),
    }
}

fn invalid_frame() -> Error {
    Error::protocol("The relay returned an invalid Connected Agents frame.")
}
fn transport() -> Error {
    Error::new(
        8,
        "bridge_transport",
        "The Connected Agents relay is unavailable.",
    )
}
