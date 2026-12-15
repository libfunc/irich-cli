use clap::{Args, ValueEnum};
use reqwest::{blocking::Body, header};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    api::{Api, Error, Result, read_response, revision, string},
    auth::operation,
    check_interrupt,
};

const CONTROL_LIMIT: u64 = 2 * 1024 * 1024;

pub fn read_text(path: &Path) -> Result<String> {
    let file = File::open(path).map_err(|_| Error::local("Could not open the input file."))?;
    let mut text = String::new();
    file.take(CONTROL_LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(|_| Error::usage("The input file must contain valid UTF-8."))?;
    if text.len() as u64 > CONTROL_LIMIT {
        return Err(Error::new(
            7,
            "file_too_large",
            "The input exceeds the 2 MiB control body limit.",
        ));
    }
    Ok(text)
}

pub fn read_json_object(path: &Path) -> Result<Value> {
    serde_json::from_str::<Value>(&read_text(path)?)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| Error::usage("The input file must contain a JSON object."))
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Csv,
    Jsonl,
    Parquet,
}

impl Format {
    fn infer(path: &Path, explicit: Option<Self>) -> Result<Self> {
        if let Some(format) = explicit {
            return Ok(format);
        }
        match path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("csv") => Ok(Self::Csv),
            Some("jsonl" | "ndjson") => Ok(Self::Jsonl),
            Some("parquet") => Ok(Self::Parquet),
            _ => Err(Error::usage(
                "Use a .csv, .jsonl or .parquet file or specify --format.",
            )),
        }
    }

    fn wire(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Parquet => "parquet",
        }
    }

    fn mime(self) -> &'static str {
        match self {
            Self::Csv => "text/csv",
            Self::Jsonl => "application/x-ndjson",
            Self::Parquet => "application/vnd.apache.parquet",
        }
    }
}

#[derive(Args)]
pub struct Destination {
    /// Destination file. The extension supplies the format unless --format is set.
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long, value_enum)]
    format: Option<Format>,
    /// Replace an existing file after a complete export.
    #[arg(long)]
    overwrite: bool,
}

impl Destination {
    pub fn run(&self, api: &Api, id: &str) -> Result<Value> {
        let format = Format::infer(&self.output, self.format)?;
        self.download(
            api,
            json!({"kind": "run", "id": id, "format": format.wire()}),
            format,
        )
    }

    pub fn dataset(&self, api: &Api, reference: Value, columns: Vec<String>) -> Result<Value> {
        let format = Format::infer(&self.output, self.format)?;
        self.download(api, json!({"kind":"dataset", "reference":reference, "columns":columns, "format":format.wire()}), format)
    }

    pub fn optional(
        output: Option<PathBuf>,
        format: Option<Format>,
        overwrite: bool,
    ) -> Option<Self> {
        output.map(|output| Self {
            output,
            format,
            overwrite,
        })
    }

    fn download(&self, api: &Api, request: Value, format: Format) -> Result<Value> {
        if !self.overwrite
            && self
                .output
                .try_exists()
                .map_err(|_| Error::local("Could not inspect the destination."))?
        {
            return Err(Error::new(
                6,
                "output_exists",
                "The destination already exists. Use --overwrite to replace it.",
            ));
        }
        let mut response = api.request(&["exports"], |client, url| {
            Ok(client.post(url).json(&request))
        })?;
        let headers = response.headers();
        let mime = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap_or("");
        let attachment = headers
            .get(header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("attachment"))
            });
        if response.status() != reqwest::StatusCode::OK || mime != format.mime() || !attachment {
            return Err(Error::protocol(
                "The service did not return the requested file attachment.",
            ));
        }
        let expected = response.content_length();
        let parent = self
            .output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| {
            Error::local("Could not open a temporary file next to the destination.")
        })?;
        eprintln!("Downloading {} attachment…", format.wire());
        let mut buffer = [0; 64 * 1024];
        let mut bytes = 0;
        loop {
            check_interrupt()?;
            let count = response.read(&mut buffer).map_err(|_| {
                Error::new(
                    8,
                    "transfer_interrupted",
                    "The export was interrupted. The destination was not replaced.",
                )
            })?;
            if count == 0 {
                break;
            }
            temp.write_all(&buffer[..count])
                .map_err(|_| Error::local("Could not write the export file."))?;
            bytes += count as u64;
        }
        if expected.is_some_and(|expected| expected != bytes) {
            return Err(Error::new(
                8,
                "transfer_interrupted",
                "The attachment was incomplete.",
            ));
        }
        temp.as_file()
            .sync_all()
            .map_err(|_| Error::local("Could not flush the export file."))?;
        check_interrupt()?;
        let result = if self.overwrite {
            temp.persist(&self.output)
        } else {
            temp.persist_noclobber(&self.output)
        };
        result.map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists {
                Error::new(6, "output_exists", "The destination already exists.")
            } else {
                Error::local("Could not publish the completed export file.")
            }
        })?;
        Ok(
            json!({"output": self.output.to_string_lossy(), "bytes": bytes, "format": format.wire()}),
        )
    }
}

#[derive(Args)]
pub struct UploadInput {
    pub file: PathBuf,
    #[arg(long, value_enum)]
    format: Option<Format>,
    /// Read CSV in the lossless i.rich dialect used by exports.
    #[arg(long, conflicts_with_all = ["csv_null", "csv_preserve_empty"])]
    irich_csv: bool,
    /// Override the CSV field that represents NULL (empty by default).
    #[arg(long, conflicts_with = "csv_preserve_empty")]
    csv_null: Option<String>,
    /// Treat empty CSV fields as empty strings.
    #[arg(long)]
    csv_preserve_empty: bool,
}

pub struct Inspection {
    pub response: Value,
    csv_null: Option<String>,
}

impl UploadInput {
    pub fn inspect(&self, api: &Api) -> Result<Inspection> {
        let format = Format::infer(&self.file, self.format)?;
        let mut params = vec![("format", format.wire())];
        if !matches!(format, Format::Csv)
            && (self.irich_csv || self.csv_null.is_some() || self.csv_preserve_empty)
        {
            return Err(Error::usage("CSV options require a CSV input file."));
        }
        if self.irich_csv {
            params.push(("csv_dialect", "irich"));
        }
        if self.csv_preserve_empty {
            params.push(("csv_preserve_empty", "true"));
        }
        if let Some(null) = &self.csv_null {
            params.push(("csv_null", null));
        }
        eprintln!("Uploading {} for inspection…", format.wire());
        let response = api.request(&["imports"], |client, url| {
            let file = File::open(&self.file)
                .map_err(|_| Error::local("Could not open the upload file."))?;
            let metadata = file
                .metadata()
                .map_err(|_| Error::local("Could not inspect the upload file."))?;
            if !metadata.is_file() {
                return Err(Error::usage("The upload input must be a regular file."));
            }
            // Sized streaming body keeps memory bounded and allows the server to reject oversized files early.
            Ok(client
                .post(url)
                .query(&params)
                .header(header::CONTENT_TYPE, format.mime())
                .body(Body::sized(file, metadata.len())))
        })?;
        let response = read_response(response)?;
        let csv_null = if self.csv_preserve_empty {
            None
        } else {
            Some(self.csv_null.clone().unwrap_or_default())
        };
        Ok(Inspection { response, csv_null })
    }
}

#[derive(Clone, Copy)]
pub enum ImportMode {
    Create,
    Replace,
    Append,
    Upsert,
}

impl ImportMode {
    fn wire(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
            Self::Append => "append",
            Self::Upsert => "upsert",
        }
    }
}

pub struct ImportTarget {
    pub id: String,
    pub current: Value,
}

#[derive(Args)]
pub struct ImportOptions {
    /// JSON DataSchema declaring columns, types, units, sensitivity and optional keys.
    #[arg(long)]
    schema: Option<PathBuf>,
    /// JSON ImportProvenance describing the data and any Research exports it uses.
    #[arg(long)]
    provenance: Option<PathBuf>,
    /// Approve the inspected upload and declared schema.
    #[arg(long)]
    yes: bool,
}

impl ImportOptions {
    pub fn commit(
        &self,
        api: &Api,
        input: &UploadInput,
        mode: ImportMode,
        name: &str,
        target: Option<ImportTarget>,
    ) -> Result<Value> {
        let declared = self.schema.as_deref().map(read_json_object).transpose()?;
        let provenance = self
            .provenance
            .as_deref()
            .map(read_json_object)
            .transpose()?;
        let inspection = input.inspect(api)?;
        let upload = string(&inspection.response, "id")?;
        let schema = if let Some(schema) = declared {
            schema
        } else if let Some(prior) = target.as_ref() {
            prior.current["schema"].clone()
        } else {
            inspection.response["schema"].clone()
        };
        if !schema["columns"].is_array() {
            return Err(Error::usage("An import schema must declare its columns."));
        }
        let mut command = json!({"upload":upload, "operation_id":operation()?,
            "expected_revision":0, "schema":schema, "title":name, "mode":mode.wire(),
            "csv_null":inspection.csv_null});
        if let Some(provenance) = provenance {
            command["provenance"] = provenance;
        }
        let check_impact = target.is_some();
        if let Some(target) = target {
            command["expected_revision"] = revision(&target.current)?.into();
            command["target"] = json!({"kind":"dataset", "id":target.id, "version":"latest"});
        }
        eprintln!(
            "Inspected upload {upload} with {} rows.",
            inspection.response["rows"]
        );
        commit_import(api, &command, self.yes, check_impact)
    }
}

pub fn commit_inspected(api: &Api, command: &Value, yes: bool) -> Result<Value> {
    // A replay with explicit approval goes straight to commit, where the
    // service can return the original receipt even if the upload has expired.
    commit_import(api, command, yes, false)
}

fn commit_import(api: &Api, command: &Value, yes: bool, check_impact: bool) -> Result<Value> {
    let upload = command["upload"]
        .as_str()
        .ok_or_else(|| Error::usage("The ImportCommand must have an upload ID."))?;
    let mut terminal = ConfirmationTerminal::open(
        yes,
        "Pass --yes to approve a noninteractive import, or use dataset inspect and dataset commit.",
    )?;
    if check_impact || terminal.is_some() {
        let impact = api.post(&["imports", upload, "impact"], command)?;
        if impact["incompatible"] == true {
            return Err(Error::new(
                6,
                "schema_confirmation_required",
                "Confirm incompatible Dataset replacements on the i.rich website.",
            ));
        }
        if let Some(terminal) = &mut terminal {
            let sample = impact
                .get("sample")
                .filter(|sample| sample.is_array())
                .ok_or_else(|| {
                    Error::protocol("The import review is missing its normalized sample.")
                })?;
            terminal.show_import(&command["schema"], sample)?;
            terminal.confirm("Commit this upload?")?;
        }
    }
    api.post(&["imports", upload, "commit"], command)
}

pub fn confirm(yes: bool, prompt: &str, hint: &str) -> Result<()> {
    if let Some(mut terminal) = ConfirmationTerminal::open(yes, hint)? {
        terminal.confirm(prompt)?;
    }
    Ok(())
}

struct ConfirmationTerminal {
    output: File,
}

impl ConfirmationTerminal {
    fn open(yes: bool, hint: &str) -> Result<Option<Self>> {
        if yes {
            return Ok(None);
        }
        if !io::stdin().is_terminal() {
            return Err(Error::usage(hint));
        }
        #[cfg(unix)]
        let path = "/dev/tty";
        #[cfg(windows)]
        let path = "CONOUT$";
        let output = File::options().write(true).open(path).map_err(|_| {
            Error::local("Could not open the controlling terminal for confirmation.")
        })?;
        if !output.is_terminal() {
            return Err(Error::usage(hint));
        }
        Ok(Some(Self { output }))
    }

    fn show_import(&mut self, schema: &Value, sample: &Value) -> Result<()> {
        writeln!(
            self.output,
            "Schema to commit {schema}
Normalized sample {sample}"
        )
        .map_err(|_| Error::local("Could not display the import review."))
    }

    fn confirm(&mut self, prompt: &str) -> Result<()> {
        write!(self.output, "{prompt} [y/N] ")
            .and_then(|()| self.output.flush())
            .map_err(|_| Error::local("Could not display the confirmation prompt."))?;
        let mut answer = String::new();
        io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|_| Error::local("Could not read confirmation."))?;
        if answer.trim().eq_ignore_ascii_case("y") || answer.trim().eq_ignore_ascii_case("yes") {
            Ok(())
        } else {
            Err(Error::new(
                9,
                "confirmation_declined",
                "Confirmation declined.",
            ))
        }
    }
}
