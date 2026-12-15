#![cfg(debug_assertions)]

use mockito::{Matcher, Server};
use serde_json::{Value, json};
use std::process::Command;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../contracts/examples.json")).unwrap()
}

#[test]
fn export_denial_leaves_no_file() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let denied_output = temp.path().join("denied.csv");
    let session = http
        .mock(
            "GET",
            Matcher::Regex("^/_test/session/[a-zA-Z0-9_-]+$".into()),
        )
        .with_header("content-type", "application/json")
        .with_body(r#"{"access_token":"synthetic","expires_at":4102444800}"#)
        .create();
    let export = http
        .mock("POST", "/api/research/exports")
        .match_header("authorization", "Bearer synthetic")
        .match_body(Matcher::Json(fixture()["export_run"].clone()))
        .with_status(403)
        .with_header("content-type", "application/json")
        .with_body(
            json!({"code":"forbidden","message":"Export is forbidden.","retry_after_seconds":null})
                .to_string(),
        )
        .create();

    let output = Command::new(env!("CARGO_BIN_EXE_irich"))
        .env("IRICH_CONFIG_DIR", temp.path())
        .env("IRICH_CLI_TEST_VAULT", http.url())
        .args([
            "--origin",
            &http.url(),
            "query",
            "export",
            "AAAAAAAAAAAAAAAAAAAAAg",
            "--output",
        ])
        .arg(&denied_output)
        .arg("--json")
        .output()
        .unwrap();
    assert!(!denied_output.exists());
    assert_eq!(output.status.code(), Some(4), "{:?}", output);
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr).unwrap()["code"],
        "forbidden"
    );
    session.assert();
    export.assert();
}

#[test]
fn json_preview_and_progress_use_separate_streams() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let example = fixture();
    let session = http
        .mock(
            "GET",
            Matcher::Regex("^/_test/session/[a-zA-Z0-9_-]+$".into()),
        )
        .expect_at_least(1)
        .with_header("content-type", "application/json")
        .with_body(r#"{"access_token":"synthetic","expires_at":4102444800}"#)
        .create();
    let rows = http
        .mock("GET", "/api/research/runs/AAAAAAAAAAAAAAAAAAAAAg/rows")
        .match_header("authorization", "Bearer synthetic")
        .with_header("content-type", "application/json")
        .with_body(example["ready_preview"].to_string())
        .create();
    let output = Command::new(env!("CARGO_BIN_EXE_irich"))
        .env("IRICH_CONFIG_DIR", temp.path())
        .env("IRICH_CLI_TEST_VAULT", http.url())
        .args([
            "--origin",
            &http.url(),
            "query",
            "rows",
            "AAAAAAAAAAAAAAAAAAAAAg",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        example["ready_preview"]
    );
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("Preview")
    );
    rows.assert();
    session.assert();
}

#[test]
fn server_examples_match_the_exported_json_schemas() {
    let examples = fixture();
    for (name, schema) in [
        ("validate", "QuerySpec"),
        ("save_query", "SaveQuery"),
        ("run_inline", "RunRequest"),
        ("run_saved", "RunRequest"),
        ("ready_preview", "RunPage"),
        ("import_csv_query", "ResearchImportQuery"),
        ("inspected_upload", "ImportPreview"),
        ("import_impact", "ResearchImportImpact"),
        ("commit_upload", "ImportCommand"),
        ("append_shared", "ImportCommand"),
        ("restore_shared", "RestoreDatasetCommand"),
        ("refresh_shared", "RefreshRequest"),
        ("export_run", "ResearchExportRequest"),
        ("request_history", "HistoryBackfillRequest"),
        ("retryable_error", "ResearchApiError"),
        ("quota_error", "ResearchApiError"),
        ("dataset_usage", "ResearchQuotaView"),
        ("cli_whoami", "ResearchCliIdentity"),
        ("saved_dataset_metadata", "ResearchDatasetView"),
    ] {
        assert_schema(schema, &examples[name]);
    }
}

fn assert_schema(name: &str, value: &Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contracts/schemas")
        .join(format!("{name}.json"));
    let schema: Value = serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap();
    if let Err(error) = jsonschema::validate(&schema, value) {
        panic!("{name}: {error}");
    }
}

const RUN_ID: &str = "AAAAAAAAAAAAAAAAAAAAAg";
const AUTH_HEADER: &str = "Bearer synthetic";
const STORE_PATH: &str = "^/_test/session/[a-zA-Z0-9_-]+$";

fn command(origin: &str, vault: &str, temp: &tempfile::TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_irich"));
    command
        .env("IRICH_CONFIG_DIR", temp.path())
        .env("IRICH_CLI_TEST_VAULT", vault)
        .args(["--origin", origin, "--json"]);
    command
}

fn session(http: &mut Server) -> mockito::Mock {
    http.mock("GET", Matcher::Regex(STORE_PATH.into()))
        .expect_at_least(1)
        .with_header("content-type", "application/json")
        .with_body(r#"{"access_token":"synthetic","expires_at":4102444800}"#)
        .create()
}

fn success(output: std::process::Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn inline_run_pins_typed_values_and_reads_a_page() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let saved = session(&mut http);
    let sql = temp.path().join("example.sql");
    let spec = &fixture()["validate"];
    std::fs::write(&sql, spec["sql"].as_str().unwrap()).unwrap();
    let params = temp.path().join("params.json");
    std::fs::write(
        &params,
        r#"{"amount":{"type":"int64","value":"9007199254740993"}}"#,
    )
    .unwrap();
    let start = http
        .mock("POST", "/api/research/runs")
        .match_header("authorization", AUTH_HEADER)
        .match_request(move |request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            assert_schema("RunRequest", &body);
            body["input"]["spec"]["parameters"]["amount"]["value_type"] == "int64"
                && body["parameters"]["amount"]["value"] == "9007199254740993"
        })
        .with_status(202)
        .with_body(json!({"id":RUN_ID,"status":"queued","expires_at":4102444800u64}).to_string())
        .create();
    let mut page = fixture()["ready_preview"].clone();
    let mut status = page.clone();
    status["rows"] = json!([]);
    let poll = http
        .mock("GET", format!("/api/research/runs/{RUN_ID}").as_str())
        .with_body(status.to_string())
        .create();
    let first = http
        .mock("GET", format!("/api/research/runs/{RUN_ID}/rows").as_str())
        .with_body(page.to_string())
        .create();
    page["next_cursor"] = json!(2);
    page["preview"] = json!(false);
    let next = http
        .mock(
            "GET",
            format!("/api/research/runs/{RUN_ID}/rows?cursor=1").as_str(),
        )
        .with_body(page.to_string())
        .create();
    let value = success(
        command(&http.url(), &http.url(), &temp)
            .args(["query", "run", "--file"])
            .arg(sql)
            .arg("--params")
            .arg(params)
            .output()
            .unwrap(),
    );
    assert_schema("RunPage", &value);
    assert_eq!(value["rows"][0]["amount"], "42");
    assert_eq!(
        success(
            command(&http.url(), &http.url(), &temp)
                .args(["query", "rows", RUN_ID, "--cursor", "1"])
                .output()
                .unwrap()
        ),
        page
    );
    saved.assert();
    start.assert();
    poll.assert();
    first.assert();
    next.assert();
}

#[test]
fn oauth_uses_pkce_and_rotates_then_revokes_the_profile_connection() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    use std::{
        collections::HashMap,
        io::{BufRead, BufReader},
        process::Stdio,
    };
    use url::{Url, form_urlencoded};

    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let origin = http.url();
    let resource = format!("{origin}/api/research");
    let empty = http
        .mock("GET", Matcher::Regex(STORE_PATH.into()))
        .with_status(404)
        .create();
    let mut login = command(&origin, &origin, &temp)
        .args(["login", "--no-browser"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(login.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    assert!(line.starts_with("Open this authorization URL"), "{line:?}");
    line.clear();
    stderr.read_line(&mut line).unwrap();

    let authorize = Url::parse(line.trim()).unwrap();
    assert_eq!(authorize.path(), "/oauth/authorize");
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<HashMap<_, _>>();
    assert_eq!(fields["client_id"], "irich-cli");
    assert_eq!(fields["resource"], resource);
    assert_eq!(fields["scope"], "irich.connect offline_access");
    assert_eq!(fields["code_challenge_method"], "S256");
    assert!(fields["redirect_uri"].starts_with("http://127.0.0.1:"));
    let mut callback = Url::parse(&fields["redirect_uri"]).unwrap();
    assert_eq!(callback.path(), "/callback");
    callback
        .query_pairs_mut()
        .append_pair("code", "synthetic-code")
        .append_pair("state", &fields["state"])
        .append_pair("iss", "http://127.0.0.1:1");
    assert_eq!(
        reqwest::blocking::get(callback.clone()).unwrap().status(),
        400
    );
    callback
        .query_pairs_mut()
        .clear()
        .append_pair("code", "synthetic-code")
        .append_pair("state", &fields["state"])
        .append_pair("iss", &origin);

    let login_reply = json!({"access_token":"synthetic-access", "refresh_token":"synthetic-refresh",
        "token_type":"Bearer", "expires_in":1});
    let login_resource = resource.clone();
    let exchange = http
        .mock("POST", "/oauth/token")
        .match_request(move |request| {
            let form = form_urlencoded::parse(request.body().unwrap())
                .into_owned()
                .collect::<HashMap<_, _>>();
            form["grant_type"] == "authorization_code"
                && form["code"] == "synthetic-code"
                && form["client_id"] == "irich-cli"
                && form["resource"] == login_resource
                && form["redirect_uri"] == fields["redirect_uri"]
                && URL_SAFE_NO_PAD.encode(Sha256::digest(&form["code_verifier"]))
                    == fields["code_challenge"]
        })
        .with_body(login_reply.to_string())
        .create();
    let put = http
        .mock("PUT", Matcher::Regex(STORE_PATH.into()))
        .match_body(Matcher::PartialJson(
            json!({"access_token":"synthetic-access", "refresh_token":"synthetic-refresh"}),
        ))
        .with_status(204)
        .create();
    assert_eq!(reqwest::blocking::get(callback).unwrap().status(), 200);
    assert_eq!(success(login.wait_with_output().unwrap())["origin"], origin);
    empty.assert();
    empty.remove();
    exchange.assert();
    put.assert();
    let old = http.mock("GET", Matcher::Regex(STORE_PATH.into()))
        .with_body(r#"{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":1}"#).create();
    let refresh_resource = resource.clone();
    let refresh = http
        .mock("POST", "/oauth/token")
        .match_request(move |request| {
            let form = form_urlencoded::parse(request.body().unwrap())
                .into_owned()
                .collect::<HashMap<_, _>>();
            form.get("grant_type")
                .is_some_and(|value| value == "refresh_token")
                && form["refresh_token"] == "synthetic-refresh"
                && form["resource"] == refresh_resource
                && form["client_id"] == "irich-cli"
        })
        .with_body(
            json!({"access_token":"synthetic-rotated", "refresh_token":"synthetic-next",
        "token_type":"Bearer", "expires_in":1800})
            .to_string(),
        )
        .create();
    let put_rotated = http
        .mock("PUT", Matcher::Regex(STORE_PATH.into()))
        .match_body(Matcher::PartialJson(
            json!({"access_token":"synthetic-rotated", "refresh_token":"synthetic-next"}),
        ))
        .with_status(204)
        .create();
    let id = http
        .mock("GET", "/api/research/whoami")
        .match_header("authorization", "Bearer synthetic-rotated")
        .with_body(fixture()["cli_whoami"].to_string())
        .create();
    assert_schema(
        "ResearchCliIdentity",
        &success(
            command(&origin, &origin, &temp)
                .arg("whoami")
                .output()
                .unwrap(),
        ),
    );
    old.assert();
    old.remove();
    refresh.assert();
    put_rotated.assert();
    id.assert();
    let current = http.mock("GET", Matcher::Regex(STORE_PATH.into()))
        .with_body(r#"{"access_token":"synthetic-rotated","refresh_token":"synthetic-next","expires_at":4102444800}"#).create();
    let revoke = http
        .mock("POST", "/oauth/revoke")
        .match_request(move |request| {
            let form = form_urlencoded::parse(request.body().unwrap())
                .into_owned()
                .collect::<HashMap<_, _>>();
            form["token"] == "synthetic-next"
                && form["resource"] == resource
                && form["client_id"] == "irich-cli"
        })
        .create();
    let delete = http
        .mock("DELETE", Matcher::Regex(STORE_PATH.into()))
        .with_status(204)
        .create();
    assert_eq!(
        success(
            command(&origin, &origin, &temp)
                .arg("logout")
                .output()
                .unwrap()
        )["signed_in"],
        false
    );
    current.assert();
    revoke.assert();
    delete.assert();
}

#[test]
fn interrupted_attachment_preserves_an_existing_output() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    let mut vault = Server::new();
    let saved = session(&mut vault);
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("preserved.csv");
    std::fs::write(&output, "previous file").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&socket);
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        assert!(
            first.starts_with("POST /api/research/exports "),
            "{first:?}"
        );
        let mut size = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(length) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                size = length.trim().parse().unwrap();
            }
        }
        std::io::copy(&mut std::io::Read::take(reader, size), &mut std::io::sink()).unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"research.csv\"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\namount\n\r\n5\r\n42").unwrap();
    });
    let response = command(&origin, &vault.url(), &temp)
        .args(["query", "export", RUN_ID, "--overwrite", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(response.status.code(), Some(8), "{response:?}");
    assert!(response.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "previous file");
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 2);
    server.join().unwrap();
    saved.assert();
}

#[test]
fn uploads_larger_than_control_json_require_explicit_noninteractive_confirmation() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let saved = session(&mut http);
    let file = temp.path().join("large.csv");
    let mut data = b"amount\n".to_vec();
    data.extend_from_slice(b"42\n".repeat(700_000).as_slice());
    assert!(data.len() > 2 * 1024 * 1024);
    std::fs::write(&file, &data).unwrap();
    let mut inspected = fixture()["inspected_upload"].clone();
    inspected["rows"] = 700_000.into();
    let id = inspected["id"].as_str().unwrap();
    let inspect = http
        .mock("POST", "/api/research/imports?format=csv")
        .match_header("authorization", AUTH_HEADER)
        .match_header("content-type", "text/csv")
        .match_request(move |request| request.body().unwrap() == &data)
        .with_status(201)
        .with_body(inspected.to_string())
        .expect(2)
        .create();
    let commit = http
        .mock(
            "POST",
            format!("/api/research/imports/{id}/commit").as_str(),
        )
        .match_request(|request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            assert_schema("ImportCommand", &body);
            body["title"] == "Dataset example"
                && body["mode"] == "create"
                && body["expected_revision"] == 0
        })
        .with_body(r#"{"id":"opaque-dataset-id","version":1,"revision":1}"#)
        .create();
    let run = || {
        let mut invocation = command(&http.url(), &http.url(), &temp);
        invocation
            .args(["dataset", "upload"])
            .arg(&file)
            .args(["--name", "Dataset example"]);
        invocation
    };
    let denied = run().output().unwrap();
    assert_eq!(denied.status.code(), Some(2), "{denied:?}");
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--yes"));
    let result = success(run().arg("--yes").output().unwrap());
    assert_schema("DatasetReceipt", &result);
    saved.assert();
    inspect.assert();
    commit.assert();
}

#[test]
fn dataset_download_resolves_a_title_across_pages_and_projects_the_pinned_version() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let title = http
        .mock(
            "GET",
            "/api/research/datasets/Synthetic%20dataset?version=3",
        )
        .with_status(404)
        .with_body(r#"{"code":"not_found","message":"The resource is unavailable.","retry_after_seconds":null}"#)
        .create();
    let first = http
        .mock("GET", "/api/research/datasets")
        .with_body(r#"{"items":[],"next_cursor":"page 2"}"#)
        .create();
    let next = http.mock("GET", "/api/research/datasets?cursor=page+2")
        .with_body(r#"{"items":[{"id":"opaque-dataset-id","kind":"dataset","title":"Synthetic dataset","version":3,"visibility":"private"}]}"#).create();
    let metadata = http
        .mock("GET", "/api/research/datasets/opaque-dataset-id?version=3")
        .with_body(fixture()["saved_dataset_metadata"].to_string())
        .create();
    let latest = http
        .mock("GET", "/api/research/datasets/opaque-dataset-id")
        .expect(0)
        .with_status(403)
        .create();
    let attachment = b"amount\n42\n";
    let export = http.mock("POST", "/api/research/exports")
        .match_header("authorization", AUTH_HEADER)
        .match_request(|request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            assert_schema("ResearchExportRequest", &body);
            body == json!({"kind":"dataset", "reference":{"kind":"dataset", "id":"opaque-dataset-id", "version":{"version":3}},
                "columns":["amount"], "format":"csv"})
        })
        .with_header("content-type", "text/csv")
        .with_header("content-disposition", "attachment; filename=research.csv")
        .with_body(attachment).create();
    let file = temp.path().join("download.csv");
    let receipt = success(
        command(&http.url(), &http.url(), &temp)
            .args([
                "dataset",
                "download",
                "Synthetic dataset",
                "--version",
                "3",
                "--column",
                "amount",
                "--output",
            ])
            .arg(&file)
            .output()
            .unwrap(),
    );
    assert_eq!(receipt["bytes"], attachment.len());
    assert_eq!(std::fs::read(file).unwrap(), attachment);
    credential.assert();
    title.assert();
    first.assert();
    next.assert();
    metadata.assert();
    latest.assert();
    export.assert();
}

#[test]
fn history_coverage_and_explicit_job_start_use_different_routes() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let request = fixture()["request_history"].clone();
    let mut window = request.clone();
    window.as_object_mut().unwrap().remove("operation");
    let coverage = http
        .mock("POST", "/api/research/history/preview")
        .match_body(Matcher::Json(window.clone()))
        .with_body(
            json!({"window":window,"remaining_pages":1,"coverage":[],"requires_rerun":true})
                .to_string(),
        )
        .create();
    let started = json!({"id":"synthetic-job","state":"queued","window":window,"wallets":[],"pages_reserved":1,
        "pages_committed":0,"remaining_pages":1,"created_at":1800000000,"updated_at":1800000000});
    let start = http
        .mock("POST", "/api/research/history")
        .match_body(Matcher::Json(request.clone()))
        .with_status(202)
        .with_body(started.to_string())
        .create();
    let args = [
        "--wallet",
        request["wallets"][0].as_str().unwrap(),
        "--start",
        request["start"].as_str().unwrap(),
        "--end",
        request["end"].as_str().unwrap(),
    ];
    let preview = success(
        command(&http.url(), &http.url(), &temp)
            .args(["history", "coverage"])
            .args(args)
            .output()
            .unwrap(),
    );
    assert_schema("HistoryBackfillPreview", &preview);
    assert_eq!(
        command(&http.url(), &http.url(), &temp)
            .args(["history", "start"])
            .args(args)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        success(
            command(&http.url(), &http.url(), &temp)
                .args([
                    "history",
                    "start",
                    "--yes",
                    "--operation-id",
                    request["operation"].as_str().unwrap()
                ])
                .args(args)
                .output()
                .unwrap()
        ),
        started
    );
    assert_schema("HistoryBackfillStatus", &started);
    credential.assert();
    coverage.assert();
    start.assert();
}

#[test]
fn profile_names_stay_distinct_on_case_insensitive_filesystems() {
    let temp = tempfile::tempdir().unwrap();
    let profile = |name: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_irich"));
        cmd.env("IRICH_CONFIG_DIR", temp.path())
            .args(["--profile", name, "--json"]);
        cmd
    };
    let profiles = [
        ("work", "https://lower.example"),
        ("Work", "https://upper.example"),
    ];
    for (name, origin) in profiles {
        assert_eq!(
            success(
                profile(name)
                    .args(["--origin", origin, "profile", "set"])
                    .output()
                    .unwrap()
            )["origin"],
            origin
        );
    }
    let distinct = std::fs::read_dir(temp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_ascii_lowercase())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(distinct.len(), profiles.len());
    for (name, origin) in profiles {
        assert_eq!(
            success(profile(name).args(["profile", "show"]).output().unwrap())["origin"],
            origin
        );
    }
}

#[test]
fn batch_schema_changes_keep_the_impact_sample_out_of_stderr() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let file = temp.path().join("sensitive.csv");
    std::fs::write(&file, "private\nnever-logged\n").unwrap();
    let metadata = http
        .mock("GET", "/api/research/datasets/opaque-dataset-id")
        .with_body(fixture()["saved_dataset_metadata"].to_string())
        .create();
    let mut inspected = fixture()["inspected_upload"].clone();
    inspected["sample"] = json!([{"private":"untyped-private-value"}]);
    let upload = inspected["id"].as_str().unwrap();
    let inspect = http
        .mock("POST", "/api/research/imports?format=csv")
        .with_status(201)
        .with_body(inspected.to_string())
        .create();
    let impact = http
        .mock(
            "POST",
            format!("/api/research/imports/{upload}/impact").as_str(),
        )
        .with_body(r#"{"incompatible":true,"affected":[],"sample":[{"private":"never-logged"}]}"#)
        .create();
    let output = command(&http.url(), &http.url(), &temp)
        .args(["dataset", "update", "opaque-dataset-id"])
        .arg(&file)
        .arg("--yes")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(6), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("schema_confirmation_required"));
    assert!(!stderr.contains("never-logged"));
    assert!(!stderr.contains("untyped-private-value"));
    credential.assert();
    metadata.assert();
    inspect.assert();
    impact.assert();
}

#[test]
fn saved_query_run_resolves_the_requested_version_before_submission() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let latest = http
        .mock("GET", "/api/research/queries/opaque-query-id")
        .with_status(403)
        .expect(0)
        .create();
    let pinned = http
        .mock("GET", "/api/research/queries/opaque-query-id?version=3")
        .with_body(r#"{"version":3}"#)
        .create();
    let mut request = fixture()["run_saved"].clone();
    request["input"]["reference"]["version"] = json!({"version":3});
    request["parameters"] = json!({});
    let run = http
        .mock("POST", "/api/research/runs")
        .match_body(Matcher::Json(request))
        .with_status(202)
        .with_body(json!({"id":RUN_ID,"status":"queued","expires_at":4102444800u64}).to_string())
        .create();
    let output = command(&http.url(), &http.url(), &temp)
        .args([
            "query",
            "run",
            "opaque-query-id",
            "--version",
            "3",
            "--detach",
        ])
        .output()
        .unwrap();
    assert_eq!(success(output)["id"], RUN_ID);
    credential.assert();
    latest.assert();
    pinned.assert();
    run.assert();
}

#[test]
fn dataset_preview_includes_the_pinned_version_in_the_continuation() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let file = &mut fixture()["saved_dataset_metadata"].clone();
    file["version"] = 3.into();
    file["head"]["version"] = 4.into();
    let page = json!({"dataset":file, "rows":[{"amount":"42"}], "next_cursor":7,
        "preview":false,"preview_limited":false,"restricted":false});
    let pinned = http
        .mock(
            "GET",
            "/api/research/datasets/opaque-dataset-id/preview?version=3",
        )
        .with_body(page.to_string())
        .create();
    let output = command(&http.url(), &http.url(), &temp)
        .args(["dataset", "preview", "opaque-dataset-id", "--version", "3"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("--version 3 --cursor 7"));
    assert_eq!(success(output), page);
    credential.assert();
    pinned.assert();
}

#[test]
fn unavailable_dataset_version_does_not_select_an_unrelated_title() {
    let mut http = Server::new();
    let temp = tempfile::tempdir().unwrap();
    let credential = session(&mut http);
    let error = json!({"code":"version_unavailable", "message":"The selected version is unavailable.",
        "retry_after_seconds":null});
    let pinned = http
        .mock("GET", "/api/research/datasets/opaque-dataset-id?version=3")
        .with_status(404)
        .with_body(error.to_string())
        .create();
    let library = http.mock("GET", "/api/research/datasets")
        .with_body(r#"{"items":[{"id":"other-dataset-id","kind":"dataset","title":"opaque-dataset-id","version":3,"visibility":"private"}]}"#).create();
    let other = http
        .mock("GET", "/api/research/datasets/other-dataset-id?version=3")
        .with_body(r#"{"head":{"title":"opaque-dataset-id"},"version":3}"#)
        .create();
    let output = command(&http.url(), &http.url(), &temp)
        .args(["dataset", "get", "opaque-dataset-id", "--version", "3"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr).unwrap(),
        error
    );
    assert!(!library.matched());
    assert!(!other.matched());
    pinned.assert();
    credential.assert();
}
