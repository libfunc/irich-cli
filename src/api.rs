use reqwest::{
    StatusCode,
    blocking::{Client, RequestBuilder, Response},
};
use serde_json::{Value, json};
use std::{io::Read, path::Path, time::Duration};
use url::Url;

use crate::{
    auth::{Profile, Session},
    check_interrupt,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error {
    pub exit: u8,
    status: Option<StatusCode>,
    body: Box<Value>,
}

impl Error {
    pub fn new(exit: u8, code: &str, message: impl Into<String>) -> Self {
        Self {
            exit,
            status: None,
            body: Box::new(
                json!({"code": code, "message": message.into(), "retry_after_seconds": null}),
            ),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(2, "invalid_input", message)
    }

    pub fn local(message: impl Into<String>) -> Self {
        Self::new(8, "local_io", message)
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(8, "unexpected_response", message)
    }

    pub fn from_response(response: Response) -> Self {
        let status = response.status();
        let exit = match status.as_u16() {
            400 | 415 | 422 => 2,
            401 => 3,
            403 => 4,
            404 | 410 => 5,
            409 => 6,
            413 | 429 => 7,
            _ => 8,
        };
        let body = read_response(response)
            .ok()
            .filter(|value| value["code"].is_string() && value["message"].is_string())
            .unwrap_or_else(|| {
                json!({
                    "code": "http_error",
                    "message": format!("The service returned HTTP {}.", status.as_u16()),
                    "retry_after_seconds": null
                })
            });
        Self {
            exit,
            status: Some(status),
            body: Box::new(body),
        }
    }

    pub fn is_object_not_found(&self) -> bool {
        self.status == Some(StatusCode::NOT_FOUND) && self.body["code"] == "not_found"
    }

    pub fn from_work(issue: &Value, fallback: &str) -> Self {
        if issue["code"].is_string() && issue["message"].is_string() {
            Self {
                exit: 9,
                status: None,
                body: Box::new(issue.clone()),
            }
        } else {
            Self::new(9, "work_failed", fallback)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn message(&self) -> &str {
        self.body["message"].as_str().unwrap_or("Request failed.")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("outcome_unknown")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn is_transient_bridge(&self) -> bool {
        self.body["code"] == "bridge_transport"
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn is_bridge_revoked(&self) -> bool {
        self.body["code"] == "device_revoked"
    }

    pub fn print(&self, json: bool) {
        if json {
            eprintln!("{}", self.body);
        } else {
            let code = self.body["code"].as_str().unwrap_or("error");
            let message = self.body["message"].as_str().unwrap_or("Request failed.");
            eprintln!("{code}: {message}");
            if let Some(seconds) = self.body["retry_after_seconds"].as_u64() {
                eprintln!("Retry after {seconds} seconds.");
            }
            if let Some(quota) = self.body.get("quota") {
                eprintln!("Quota {quota}");
            }
        }
    }
}

pub struct Api<'a> {
    client: Client,
    profile: &'a Profile,
    session: Session<'a>,
}

impl<'a> Api<'a> {
    pub fn new(profile: &'a Profile, client: Client) -> Self {
        Self {
            session: Session::new(profile, client.clone()),
            profile,
            client,
        }
    }

    pub fn get(&self, path: &[&str], params: &[(&str, String)]) -> Result<Value> {
        let response = self.request(path, |client, url| Ok(client.get(url).query(params)))?;
        read_response(response)
    }

    pub fn post(&self, path: &[&str], body: &Value) -> Result<Value> {
        let response = self.request(path, |client, url| Ok(client.post(url).json(body)))?;
        read_response(response)
    }

    pub fn put(&self, path: &[&str], body: &Value) -> Result<Value> {
        let response = self.request(path, |client, url| Ok(client.put(url).json(body)))?;
        read_response(response)
    }

    pub fn cancel_run(&self, id: &str) -> Result<()> {
        self.request(&["runs", id, "cancel"], |client, url| Ok(client.post(url)))?;
        Ok(())
    }

    pub fn request(
        &self,
        path: &[&str],
        build: impl Fn(&Client, Url) -> Result<RequestBuilder>,
    ) -> Result<Response> {
        let mut url = self.profile.endpoint(&["api", "research"]);
        {
            let mut segments = url.path_segments_mut().expect("HTTP origin");
            for part in path {
                // Dot segments cannot be represented as a single URL path component.
                if part.is_empty() || *part == "." || *part == ".." {
                    return Err(Error::usage("Expected a nonempty resource ID."));
                }
                segments.push(part);
            }
        }
        check_interrupt()?;
        let access = self.session.access(None)?;
        let send = |token: &str| {
            build(&self.client, url.clone())?
                .bearer_auth(token)
                .send()
                .map_err(network_error)
        };
        let mut response = send(&access)?;
        if response.status() == StatusCode::UNAUTHORIZED {
            drop(response);
            response = send(&self.session.access(Some(&access))?)?;
        }
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(Error::from_response(response))
        }
    }
}

pub fn http_client(ca_cert: Option<&Path>) -> Result<Client> {
    build_http_client(Client::builder(), ca_cert)
}

pub(crate) fn build_http_client(
    builder: reqwest::blocking::ClientBuilder,
    ca_cert: Option<&Path>,
) -> Result<Client> {
    let mut builder = builder
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = ca_cert {
        let pem = std::fs::read(path)
            .map_err(|_| Error::local("Could not read the TLS certificate file."))?;
        let certificates = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| {
            Error::usage("The TLS certificate file must be a PEM certificate bundle.")
        })?;
        if certificates.is_empty() {
            return Err(Error::usage(
                "The TLS certificate file has no certificates.",
            ));
        }
        builder = builder.tls_certs_merge(certificates);
    }
    builder
        .build()
        .map_err(|_| Error::local("Could not initialize the HTTP client."))
}

pub fn network_error(error: reqwest::Error) -> Error {
    let message = if error.is_timeout() {
        "The Research service did not respond in time."
    } else {
        "Could not complete the request to the Research service. Verify the origin, TLS and connectivity."
    };
    Error::new(8, "transport_error", message)
}

pub fn read_response(response: Response) -> Result<Value> {
    // The server bounds control bodies and page sizes. Keep the attachment stream separate.
    const MAX_RESPONSE: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    response
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::new(8, "transport_error", "The response stream was interrupted."))?;
    if bytes.len() as u64 > MAX_RESPONSE {
        return Err(Error::protocol(
            "The Research response exceeded the control response limit.",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::protocol("Expected a JSON Research response."))
}

pub fn string<'a>(body: &'a Value, field: &str) -> Result<&'a str> {
    body[field]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::protocol(format!("The Research response is missing {field}.")))
}

pub fn revision(body: &Value) -> Result<u32> {
    body["head"]["revision"]
        .as_u64()
        .and_then(|revision| u32::try_from(revision).ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(|| Error::protocol("The Research response is missing a resource revision."))
}
