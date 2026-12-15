//! Explicit per-user startup management. Service files never contain credentials.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

use clap::Subcommand;
use serde_json::{Value, json};

use super::config::StateDir;
use crate::{
    api::{Error, Result},
    auth::Profile,
};

#[derive(Clone, Copy, Subcommand)]
pub(super) enum Action {
    Install,
    Status,
    Disable,
}

pub(super) fn execute(
    action: Action,
    state: &StateDir,
    profile: &Profile,
    ca_cert: Option<&Path>,
) -> Result<Value> {
    let home =
        dirs::home_dir().ok_or_else(|| Error::local("The home directory is unavailable."))?;
    let (_, profile_name, key) = profile.bridge_location();
    let config = state
        .root
        .parent()
        .and_then(Path::parent)
        .expect("bridge configuration root");
    let cwd = config
        .canonicalize()
        .map_err(|_| service_error("Could not resolve the i.rich profile directory."))?;
    let binary = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|_| service_error("Could not locate the i.rich executable."))?;
    let mut args = vec![
        as_text(&binary)?,
        "--origin".into(),
        state.context.origin.clone(),
        "--profile".into(),
        profile_name.to_owned(),
    ];
    if let Some(ca_cert) = ca_cert {
        let path = ca_cert
            .canonicalize()
            .map_err(|_| service_error("Could not resolve the TLS certificate file."))?;
        args.extend(["--ca-cert".into(), as_text(&path)?]);
    }
    args.extend(["bridge".into(), "run".into()]);
    #[cfg(target_os = "macos")]
    let service = Service::mac(home, key);
    #[cfg(target_os = "linux")]
    let service = Service::linux(
        dirs::config_dir().unwrap_or_else(|| home.join(".config")),
        key,
    );
    service.change(action, &args, &cwd)
}

struct Service {
    manager: PathBuf,
    path: PathBuf,
    name: String,
    #[cfg(target_os = "macos")]
    domain: String,
}

impl Service {
    #[cfg(target_os = "macos")]
    fn mac(home: PathBuf, key: String) -> Self {
        let name = format!("rich.i.bridge.{key}");
        Self {
            manager: PathBuf::from("/bin/launchctl"),
            path: home
                .join("Library/LaunchAgents")
                .join(format!("{name}.plist")),
            name,
            domain: format!("gui/{}", super::terminal::owner_uid()),
        }
    }

    #[cfg(target_os = "linux")]
    fn linux(config: PathBuf, key: String) -> Self {
        let name = format!("irich-bridge-{key}.service");
        Self {
            manager: PathBuf::from("/usr/bin/systemctl"),
            path: config.join("systemd/user").join(&name),
            name,
        }
    }

    fn change(&self, action: Action, args: &[String], config: &Path) -> Result<Value> {
        match action {
            Action::Install => {
                let parent = self.path.parent().expect("service path has a directory");
                fs::create_dir_all(parent)
                    .map_err(|_| service_error("Could not create the user service directory."))?;
                let mut file = tempfile::NamedTempFile::new_in(parent)
                    .map_err(|_| service_error("Could not prepare the user service."))?;
                file.write_all(self.definition(args, config)?.as_bytes())
                    .and_then(|()| file.as_file().sync_all())
                    .map_err(|_| service_error("Could not write the user service."))?;
                file.persist_noclobber(&self.path).map_err(|_| service_error("A service file already exists or could not be written. Use bridge service status or disable."))?;
                if let Err(error) = self.enable() {
                    // Leave the explicit installation visible to status and disable
                    // when the manager cannot report whether an action took effect.
                    return Err(service_error(format!(
                        "{} Service file: {}",
                        error.message(),
                        self.path.display()
                    )));
                }
                Ok(self.summary(true))
            }
            Action::Status => Ok(self.summary(self.running()?)),
            Action::Disable => {
                if self.path.exists() {
                    // Keep a discoverable service file if the manager is unavailable.
                    self.disable()?;
                    fs::remove_file(&self.path)
                        .map_err(|_| service_error("Could not remove the service file."))?;
                    #[cfg(target_os = "linux")]
                    check(self.manager(&["--user", "daemon-reload"])?)
                        .map_err(|_| service_error("Could not reload the user service manager."))?;
                }
                Ok(self.summary(false))
            }
        }
    }

    fn summary(&self, running: bool) -> Value {
        json!({"service":self.name,"path":self.path,"configured":self.path.is_file(),"running":running,
            "disable":"irich bridge service disable"})
    }

    fn manager(&self, arguments: &[&str]) -> Result<ExitStatus> {
        Command::new(&self.manager)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| service_error("Could not reach the user service manager."))
    }

    #[cfg(target_os = "linux")]
    fn definition(&self, args: &[String], config: &Path) -> Result<String> {
        let command = args
            .iter()
            .map(|arg| systemd_quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let environment = systemd_quote(&format!("IRICH_CONFIG_DIR={}", as_text(config)?));
        // The service supervises the relay connection. Detached session
        // workers and native terminals have their own verified lifetimes.
        Ok(format!(
            "[Unit]\nDescription=i.rich Connected Agents\nAfter=network-online.target\n\n[Service]\nType=simple\nKillMode=process\nEnvironment={environment}\nExecStart={command}\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n"
        ))
    }

    #[cfg(target_os = "linux")]
    fn enable(&self) -> Result<()> {
        check(self.manager(&["--user", "daemon-reload"])?)?;
        check(self.manager(&["--user", "enable", "--now", &self.name])?)
    }

    #[cfg(target_os = "linux")]
    fn running(&self) -> Result<bool> {
        Ok(self
            .manager(&["--user", "is-active", "--quiet", &self.name])?
            .success())
    }

    #[cfg(target_os = "linux")]
    fn disable(&self) -> Result<()> {
        check(self.manager(&["--user", "disable", "--now", &self.name])?)
    }

    #[cfg(target_os = "macos")]
    fn definition(&self, args: &[String], config: &Path) -> Result<String> {
        let command = args
            .iter()
            .map(|arg| format!("<string>{}</string>", xml(arg)))
            .collect::<Vec<_>>()
            .join("\n");
        let label = xml(&self.name);
        let config = xml(&as_text(config)?);
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{label}</string>\n<key>ProgramArguments</key><array>{command}</array>\n<key>EnvironmentVariables</key><dict><key>IRICH_CONFIG_DIR</key><string>{config}</string></dict>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>5</integer>\n</dict></plist>\n"
        ))
    }

    #[cfg(target_os = "macos")]
    fn enable(&self) -> Result<()> {
        check(self.manager(&["bootstrap", &self.domain, &as_text(&self.path)?])?)
    }

    #[cfg(target_os = "macos")]
    fn running(&self) -> Result<bool> {
        let target = format!("{}/{}", self.domain, self.name);
        Ok(self.manager(&["print", &target])?.success())
    }

    #[cfg(target_os = "macos")]
    fn disable(&self) -> Result<()> {
        if self.running()? {
            check(self.manager(&["bootout", &self.domain, &as_text(&self.path)?])?)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn systemd_quote(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    )
}

#[cfg(target_os = "macos")]
fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn as_text(path: &Path) -> Result<String> {
    let value = path
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
        .ok_or_else(|| {
            service_error(
                "The user service path is not valid UTF-8 or contains control characters.",
            )
        })?;
    Ok(value.to_owned())
}

fn check(status: ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(service_error(
            "The user service manager rejected the operation.",
        ))
    }
}

fn service_error(message: impl Into<String>) -> Error {
    Error::new(8, "service_unavailable", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn installs_and_disables_a_user_service_through_a_fixture_manager() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path();
        let manager = directory.join("fixture-manager");
        let calls = directory.join("calls");
        fs::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
        #[cfg(target_os = "macos")]
        let mut service = Service::mac(directory.to_owned(), "fixture".to_owned());
        #[cfg(target_os = "linux")]
        let mut service = Service::linux(directory.to_owned(), "fixture".to_owned());
        service.manager = manager;
        let args = vec![
            "/tmp/irich cli".into(),
            "--origin".into(),
            "https://i.rich".into(),
            "bridge".into(),
            "run".into(),
        ];
        assert_eq!(
            service.change(Action::Install, &args, directory).unwrap()["configured"],
            true
        );
        let body = fs::read_to_string(&service.path).unwrap();
        assert!(body.contains("/tmp/irich cli"));
        assert!(body.contains("IRICH_CONFIG_DIR"));
        assert!(!body.contains("Authorization"));
        #[cfg(target_os = "linux")]
        assert!(body.lines().any(|line| line == "KillMode=process"));
        assert_eq!(
            service.change(Action::Status, &args, directory).unwrap()["running"],
            true
        );
        assert_eq!(
            service.change(Action::Disable, &args, directory).unwrap()["configured"],
            false
        );

        let calls = fs::read_to_string(calls).unwrap();
        #[cfg(target_os = "linux")]
        assert!(
            calls.contains("--user enable --now irich-bridge-fixture.service")
                && calls.contains("--user disable --now irich-bridge-fixture.service")
        );
        #[cfg(target_os = "macos")]
        assert!(calls.contains("bootstrap gui/") && calls.contains("bootout gui/"));
    }
}
