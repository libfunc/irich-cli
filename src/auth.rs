use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring::v1::{Entry, Error as KeyringError};
#[cfg(debug_assertions)]
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;

use crate::{
    api::{Error, Result, network_error, read_response},
    check_interrupt,
};

const CLIENT_ID: &str = "irich-cli";
const KEYRING_SERVICE: &str = "rich.i.cli.research";
const DEFAULT_ORIGIN: &str = "https://i.rich";

#[derive(Deserialize, Serialize)]
struct Config {
    origin: String,
}

pub struct Profile {
    pub origin: Url,
    name: String,
    dir: PathBuf,
}

impl Profile {
    #[cfg(test)]
    pub(crate) fn fixture(origin: &str, dir: PathBuf) -> Self {
        Self {
            origin: parse_origin(origin).unwrap(),
            name: "fixture".to_owned(),
            dir,
        }
    }

    pub fn load(name: &str, origin: Option<&str>) -> Result<Self> {
        if name.is_empty()
            || name.len() > 48
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(Error::usage(
                "A profile name may contain up to 48 letters, digits, underscores or hyphens.",
            ));
        }
        let dir = std::env::var_os("IRICH_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs::config_dir().map(|dir| dir.join("irich")))
            .ok_or_else(|| Error::local("No configuration directory is available."))?;
        let stored = if origin.is_none() {
            match fs::read(profile_path(&dir, name)) {
                Ok(bytes) => Some(
                    serde_json::from_slice::<Config>(&bytes)
                        .map_err(|_| Error::local("The profile configuration is invalid."))?
                        .origin,
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(Error::local("Could not read the profile configuration.")),
            }
        } else {
            None
        };
        let origin = parse_origin(origin.or(stored.as_deref()).unwrap_or(DEFAULT_ORIGIN))?;
        Ok(Self {
            origin,
            name: name.to_owned(),
            dir,
        })
    }

    pub fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .expect("HTTP origin")
            .pop_if_empty()
            .extend(segments);
        url
    }

    pub fn display(&self) -> Value {
        json!({ "profile": self.name, "origin": self.issuer() })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn bridge_location(&self) -> (&Path, &str, String) {
        (&self.dir, &self.name, self.key())
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.dir)
            .map_err(|_| Error::local("Could not create the configuration directory."))?;
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)
            .map_err(|_| Error::local("Could not prepare the profile configuration."))?;
        serde_json::to_writer_pretty(
            &mut file,
            &Config {
                origin: self.issuer(),
            },
        )
        .map_err(|_| Error::local("Could not write the profile configuration."))?;
        file.as_file()
            .sync_all()
            .map_err(|_| Error::local("Could not flush the profile configuration."))?;
        file.persist(profile_path(&self.dir, &self.name))
            .map_err(|_| Error::local("Could not save the profile configuration."))?;
        Ok(())
    }

    fn issuer(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    fn resource(&self) -> String {
        self.endpoint(&["api", "research"]).into()
    }

    fn key(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{}\n{}", self.issuer(), self.name)))
    }

    fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.dir)
            .map_err(|_| Error::local("Could not create the configuration directory."))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join(format!("{}.lock", self.key())))
            .map_err(|_| Error::local("Could not open the profile session lock."))?;
        lock.lock()
            .map_err(|_| Error::local("Could not lock the profile session."))?;
        Ok(lock)
    }
}

fn profile_path(dir: &Path, name: &str) -> PathBuf {
    // An escaped uppercase letter stays distinct on case-insensitive filesystems.
    // The escape character is disallowed in profile names.
    let mut encoded = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_ascii_uppercase() {
            encoded.push('~');
        }
        encoded.push(character.to_ascii_lowercase());
    }
    dir.join(format!("profile-{encoded}.json"))
}

fn parse_origin(raw: &str) -> Result<Url> {
    let origin =
        Url::parse(raw).map_err(|_| Error::usage("Expected a Research service origin."))?;
    if (origin.scheme() != "https" && !(origin.scheme() == "http" && literal_loopback(&origin)))
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.host().is_none()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(Error::usage(
            "Use an HTTPS origin with no path, query or credentials. HTTP is supported for loopback IP addresses.",
        ));
    }
    Ok(origin)
}

fn literal_loopback(origin: &Url) -> bool {
    match origin.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::from(ip).is_loopback(),
        Some(url::Host::Ipv6(ip)) => IpAddr::from(ip).is_loopback(),
        _ => false,
    }
}

fn random<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::local("Secure random bytes are unavailable."))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn operation() -> Result<String> {
    random::<16>()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Deserialize, Serialize)]
struct Credentials {
    access_token: String,
    refresh_token: Option<String>,
    expires_at: u64,
}

#[derive(Deserialize)]
struct OAuthTokens {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: u64,
}

pub struct Session<'a> {
    profile: &'a Profile,
    client: Client,
}

impl<'a> Session<'a> {
    pub fn new(profile: &'a Profile, client: Client) -> Self {
        Self { profile, client }
    }

    pub fn access(&self, rejected: Option<&str>) -> Result<String> {
        let _lock = self.profile.lock()?;
        let store = self.store()?;
        let old = store.load()?.ok_or_else(login_required)?;
        if rejected != Some(old.access_token.as_str()) && old.expires_at > unix_now() + 30 {
            return Ok(old.access_token);
        }
        let refresh = old.refresh_token.as_deref().ok_or_else(login_required)?;
        let tokens = self.token(&[("grant_type", "refresh_token"), ("refresh_token", refresh)])?;
        let current = Credentials {
            refresh_token: tokens.refresh_token.or(old.refresh_token),
            ..tokens
        };
        self.save_or_revoke(&store, &current)?;
        Ok(current.access_token)
    }

    pub fn login(&self, no_browser: bool) -> Result<Value> {
        let store = self.store()?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| Error::local("Could not open the local OAuth callback listener."))?;
        let address = listener
            .local_addr()
            .map_err(|_| Error::local("Could not read the local OAuth callback address."))?;
        let redirect = format!("http://{address}/callback");
        let verifier = random::<32>()?;
        let state = random::<32>()?;
        let issuer = self.profile.issuer();
        let resource = self.profile.resource();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let mut authorize = self.profile.endpoint(&["oauth", "authorize"]);
        authorize.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("resource", &resource),
            ("redirect_uri", &redirect),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", &state),
            ("scope", "irich.connect offline_access"),
        ]);
        if no_browser || open::that_detached(authorize.as_str()).is_err() {
            eprintln!("Open this authorization URL in a browser on this machine:\n{authorize}");
        } else {
            eprintln!("Waiting for browser authorization at {issuer}.");
        }
        let code = callback(listener, &redirect, &state, &issuer)?;
        let _lock = self.profile.lock()?;
        let previous = store.load()?;
        let credentials = self.token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", &verifier),
            ("redirect_uri", &redirect),
        ])?;
        if let Some(previous) = previous
            && let Err(error) = self.revoke(&previous)
        {
            let _ = self.revoke(&credentials);
            return Err(error);
        }
        self.save_or_revoke(&store, &credentials)?;
        Ok(self.profile.display())
    }

    pub fn logout(&self) -> Result<Value> {
        let _lock = self.profile.lock()?;
        let store = self.store()?;
        if let Some(tokens) = store.load()? {
            self.revoke(&tokens)?;
            store.clear()?;
        }
        Ok(
            json!({"profile": self.profile.name, "origin": self.profile.issuer(), "signed_in": false}),
        )
    }

    fn store(&self) -> Result<Store> {
        let key = self.profile.key();
        #[cfg(debug_assertions)]
        if let Some(raw) = std::env::var_os("IRICH_CLI_TEST_VAULT") {
            let raw = raw.to_str().ok_or_else(credential_error)?;
            let mut endpoint = parse_origin(raw)?;
            if !literal_loopback(&endpoint)
                || !(literal_loopback(&self.profile.origin)
                    || self.profile.origin.host_str() == Some("localhost"))
            {
                return Err(credential_error());
            }
            endpoint
                .path_segments_mut()
                .expect("HTTP origin")
                .pop_if_empty()
                .extend(["_test", "session", &key]);
            return Ok(Store::Test {
                endpoint,
                client: self.client.clone(),
            });
        }
        Entry::new(KEYRING_SERVICE, &key)
            .map(Store::Native)
            .map_err(|_| credential_error())
    }

    fn save_or_revoke(&self, store: &Store, credentials: &Credentials) -> Result<()> {
        if let Err(error) = store.save(credentials) {
            let _ = self.revoke(credentials);
            return Err(error);
        }
        Ok(())
    }

    fn token(&self, fields: &[(&str, &str)]) -> Result<Credentials> {
        let response = self.oauth_request("token", fields)?;
        if !response.status().is_success() {
            let status = response.status();
            let body = read_response(response).ok();
            let code = body.as_ref().and_then(|body| body["error"].as_str());
            return Err(match code {
                Some("invalid_grant") => login_required(),
                Some("invalid_target" | "invalid_client" | "invalid_request" | "invalid_scope") => {
                    Error::new(
                        3,
                        "oauth_rejected",
                        "Authorization was rejected. Verify the profile origin and try login again.",
                    )
                }
                _ if status.is_client_error() => Error::new(
                    3,
                    "oauth_rejected",
                    "The service rejected the OAuth request.",
                ),
                _ => Error::new(8, "oauth_unavailable", "The token service is unavailable."),
            });
        }
        let tokens: OAuthTokens =
            serde_json::from_value(read_response(response)?).map_err(|_| {
                Error::protocol("The service returned an invalid OAuth token response.")
            })?;
        if !tokens.token_type.eq_ignore_ascii_case("bearer")
            || tokens.access_token.is_empty()
            || tokens.expires_in == 0
        {
            return Err(Error::protocol(
                "The service returned an unusable OAuth token.",
            ));
        }
        Ok(Credentials {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expires_at: unix_now().saturating_add(tokens.expires_in),
        })
    }

    fn revoke(&self, tokens: &Credentials) -> Result<()> {
        let token = tokens
            .refresh_token
            .as_deref()
            .unwrap_or(&tokens.access_token);
        let response = self.oauth_request("revoke", &[("token", token)])?;
        if !response.status().is_success() {
            return Err(Error::new(
                8,
                "revocation_failed",
                "The service did not confirm revocation. Retry logout when it is available.",
            ));
        }
        Ok(())
    }

    fn oauth_request(
        &self,
        route: &str,
        fields: &[(&str, &str)],
    ) -> Result<reqwest::blocking::Response> {
        let resource = self.profile.resource();
        let mut form = fields.to_vec();
        form.extend([("client_id", CLIENT_ID), ("resource", &resource)]);
        self.client
            .post(self.profile.endpoint(&["oauth", route]))
            .form(&form)
            .send()
            .map_err(network_error)
    }
}

fn credential_error() -> Error {
    Error::new(
        3,
        "credential_store_unavailable",
        "The OS credential store is unavailable or locked. Unlock it before using this profile.",
    )
}

fn login_required() -> Error {
    Error::new(
        3,
        "login_required",
        "Run irich login for the selected profile and origin.",
    )
}

enum Store {
    Native(Entry),
    // Test-only in-memory credential fixture. Release binaries have no test adapter.
    #[cfg(debug_assertions)]
    Test {
        endpoint: Url,
        client: Client,
    },
}

impl Store {
    fn load(&self) -> Result<Option<Credentials>> {
        let value = match self {
            Self::Native(entry) => match entry.get_password() {
                Ok(value) => value,
                Err(KeyringError::NoEntry) => return Ok(None),
                Err(_) => return Err(credential_error()),
            },
            #[cfg(debug_assertions)]
            Self::Test { endpoint, client } => {
                let response = client
                    .get(endpoint.clone())
                    .send()
                    .map_err(|_| credential_error())?;
                if response.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !response.status().is_success() {
                    return Err(credential_error());
                }
                return serde_json::from_value(read_response(response)?)
                    .map(Some)
                    .map_err(|_| credential_error());
            }
        };
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|_| credential_error())
    }

    fn save(&self, credentials: &Credentials) -> Result<()> {
        match self {
            Self::Native(entry) => {
                let secret = serde_json::to_string(credentials).map_err(|_| credential_error())?;
                entry.set_password(&secret).map_err(|_| credential_error())
            }
            #[cfg(debug_assertions)]
            Self::Test { endpoint, client } => client
                .put(endpoint.clone())
                .json(credentials)
                .send()
                .and_then(reqwest::blocking::Response::error_for_status)
                .map(|_| ())
                .map_err(|_| credential_error()),
        }
    }

    fn clear(&self) -> Result<()> {
        match self {
            Self::Native(entry) => match entry.delete_credential() {
                Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                Err(_) => Err(credential_error()),
            },
            #[cfg(debug_assertions)]
            Self::Test { endpoint, client } => client
                .delete(endpoint.clone())
                .send()
                .and_then(reqwest::blocking::Response::error_for_status)
                .map(|_| ())
                .map_err(|_| credential_error()),
        }
    }
}

fn callback(listener: TcpListener, redirect: &str, state: &str, issuer: &str) -> Result<String> {
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::local("Could not configure the OAuth callback listener."))?;
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline {
        check_interrupt()?;
        match listener.accept() {
            Ok((socket, _)) => {
                if let Some(outcome) = callback_request(socket, redirect, state, issuer) {
                    return outcome;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(_) => return Err(Error::local("The OAuth callback listener failed.")),
        }
    }
    Err(Error::new(
        3,
        "oauth_timeout",
        "Browser authorization timed out. Run irich login to retry.",
    ))
}

fn callback_request(
    mut socket: TcpStream,
    redirect: &str,
    state: &str,
    issuer: &str,
) -> Option<Result<String>> {
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .ok()?;
    let mut request = BufReader::new(&socket).take(8193);
    let mut line = String::new();
    request.read_line(&mut line).ok()?;
    let mut parts = line.split_ascii_whitespace();
    let url = parts
        .next()
        .filter(|method| *method == "GET")
        .and_then(|_| parts.next())
        .and_then(|target| target.strip_prefix("/callback?"))
        .and_then(|query| Url::parse(&format!("{redirect}?{query}")).ok());
    let mut fields = std::collections::BTreeMap::new();
    let mut duplicates = false;
    if let Some(url) = url {
        for (key, value) in url.query_pairs() {
            duplicates |= fields
                .insert(key.into_owned(), value.into_owned())
                .is_some();
        }
    }
    loop {
        line.clear();
        if request.read_line(&mut line).ok()? == 0 || line == "\r\n" {
            break;
        }
    }
    let valid = !duplicates
        && request.limit() > 0
        && fields.get("iss").is_some_and(|value| value == issuer)
        && fields.get("state").is_some_and(|value| value == state);
    let (status, message, outcome) = if valid && fields.contains_key("error") {
        (
            "200 OK",
            "Authorization was declined. Return to the terminal.",
            Some(Err(Error::new(
                3,
                "oauth_denied",
                "Authorization was declined.",
            ))),
        )
    } else if let Some(code) = fields
        .remove("code")
        .filter(|code| valid && !code.is_empty())
    {
        (
            "200 OK",
            "Authorization received. Return to the terminal.",
            Some(Ok(code)),
        )
    } else {
        ("400 Bad Request", "Invalid authorization callback.", None)
    };
    let _ = write!(
        socket,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{message}",
        message.len()
    );
    outcome
}
