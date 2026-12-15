use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    mem::{MaybeUninit, size_of},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use crate::api::{Error, Result};

use super::config::executable;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub started_at: u64,
    pub uid: u32,
}

impl ProcessIdentity {
    pub fn read(pid: u32) -> Result<Self> {
        let (started_at, uid) = process_info(pid).ok_or_else(stale_process)?;
        Ok(Self {
            pid,
            started_at,
            uid,
        })
    }

    pub fn is_live(&self) -> bool {
        Self::read(self.pid).is_ok_and(|current| &current == self)
    }

    pub fn peer(stream: &UnixStream) -> Result<Self> {
        let (pid, uid) = peer_info(stream).map_err(|_| stale_process())?;
        let process = Self::read(pid)?;
        if uid != owner_uid() || uid != process.uid {
            return Err(stale_process());
        }
        Ok(process)
    }

    pub fn stop_recovered(&self) -> Result<()> {
        if !self.is_live() {
            return Ok(());
        }
        if self.uid != owner_uid() {
            return Err(stale_process());
        }
        // SAFETY: The positive PID and its owner and birth time were verified above.
        let sent = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) };
        if sent != 0 && self.is_live() {
            return Err(stale_process());
        }
        self.wait_for_exit()
    }

    fn wait_for_exit(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.is_live() {
            if Instant::now() >= deadline {
                return Err(Error::local("The owned process is still running."));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
}

pub fn owner_uid() -> u32 {
    // SAFETY: geteuid has no arguments and reads the calling process credentials.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "macos")]
fn process_info(pid: u32) -> Option<(u64, u32)> {
    let mut data = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let count = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the output allocation has the type and length required by PROC_PIDTBSDINFO.
    let read = unsafe {
        libc::proc_pidinfo(
            pid.try_into().ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            data.as_mut_ptr().cast(),
            count,
        )
    };
    if read != count {
        return None;
    }
    // SAFETY: the kernel reported writing one complete proc_bsdinfo.
    let data = unsafe { data.assume_init() };
    if data.pbi_status == libc::SZOMB {
        return None;
    }
    Some((
        data.pbi_start_tvsec * 1_000_000 + data.pbi_start_tvusec,
        data.pbi_uid,
    ))
}

#[cfg(target_os = "linux")]
fn process_info(pid: u32) -> Option<(u64, u32)> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let path = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{path}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    let started: u64 = fields.nth(18)?.parse().ok()?;
    let uid = fs::metadata(&path).ok()?.uid();
    // Process start ticks are relative to the current boot.
    let boot = u64::from_str_radix(boot_id.get(..8)?, 16).ok()?;
    Some((started.rotate_left(32) ^ boot, uid))
}

#[cfg(target_os = "macos")]
fn peer_info(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let mut pid: libc::pid_t = 0;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let mut size = size_of::<libc::pid_t>() as libc::socklen_t;
    let fd = stream.as_raw_fd();
    // SAFETY: all pointers reference live output values of the required sizes.
    let result = unsafe {
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        )
    };
    if result != 0 || size as usize != size_of::<libc::pid_t>() || pid <= 0 {
        return Err(io::Error::other("Missing Unix peer process"));
    }
    Ok((pid as u32, uid))
}

#[cfg(target_os = "linux")]
fn peer_info(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let mut credentials = MaybeUninit::<libc::ucred>::uninit();
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED writes a ucred into the properly sized output allocation.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 || size as usize != size_of::<libc::ucred>() {
        return Err(io::Error::other("Missing Unix peer credentials"));
    }
    // SAFETY: the kernel reported writing a complete ucred.
    let credentials = unsafe { credentials.assume_init() };
    if credentials.pid <= 0 {
        return Err(io::Error::other("Missing Unix peer process"));
    }
    Ok((credentials.pid as u32, credentials.uid))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SocketIdentity {
    pub locator: PathBuf,
    pub path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketIdentity {
    pub fn read(locator: &Path) -> Result<Self> {
        if !locator.is_absolute() {
            return Err(Error::usage("Provide an absolute path to the Unix socket."));
        }
        let path = locator.canonicalize().map_err(|_| stale_process())?;
        let metadata = fs::symlink_metadata(&path).map_err(|_| stale_process())?;
        let parent = path.parent().ok_or_else(stale_process)?;
        let directory = fs::metadata(parent).map_err(|_| stale_process())?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != owner_uid()
            || directory.uid() != owner_uid()
            || directory.mode() & 0o077 != 0
        {
            return Err(stale_process());
        }
        Ok(Self {
            locator: locator.to_owned(),
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn connect(
        &self,
        expected: Option<&ProcessIdentity>,
    ) -> Result<(UnixStream, ProcessIdentity)> {
        self.verify()?;
        let stream = UnixStream::connect(&self.path).map_err(|_| stale_process())?;
        let peer = ProcessIdentity::peer(&stream)?;
        self.verify()?;
        if expected.is_some_and(|process| process != &peer) {
            return Err(stale_process());
        }
        Ok((stream, peer))
    }

    fn verify(&self) -> Result<()> {
        if Self::read(&self.locator)? != *self {
            return Err(stale_process());
        }
        Ok(())
    }
}

fn stale_process() -> Error {
    Error::new(
        6,
        "reconnect_required",
        "The Unix socket or its owner could not be verified.",
    )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TerminalTarget {
    binary: PathBuf,
    socket_dir: PathBuf,
    name: String,
    pub process: ProcessIdentity,
    device: u64,
    inode: u64,
}

impl TerminalTarget {
    pub fn available() -> bool {
        screen().is_ok_and(|binary| {
            Command::new(binary)
                .arg("--version")
                .env_clear()
                .output()
                .is_ok_and(|output| {
                    String::from_utf8_lossy(&output.stdout).starts_with("Screen version ")
                })
        })
    }

    pub fn start(directory: &Path, name: &str, command: &Command) -> Result<(Self, Child)> {
        let binary = screen()?;
        let mut target = Command::new(&binary);
        target.env_clear();
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                target.env(key, value);
            }
        }
        if let Some(cwd) = command.get_current_dir() {
            target.current_dir(cwd);
        }
        let mut child = target
            .env("SCREENDIR", directory)
            .args([
                "-c",
                "/dev/null",
                "-D",
                "-m",
                "-S",
                name,
                "-T",
                "xterm-256color",
            ])
            .arg(command.get_program())
            .args(command.get_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::local("Could not start the detached Screen terminal."))?;
        let result = (|| {
            let process = ProcessIdentity::read(child.id())?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let endpoint = directory.join(format!("{}.{name}", process.pid));
            loop {
                if process.is_live()
                    && let Some(metadata) = screen_endpoint(&endpoint)
                {
                    return Ok(Self {
                        binary,
                        socket_dir: directory.to_owned(),
                        name: name.to_owned(),
                        process,
                        device: metadata.dev(),
                        inode: metadata.ino(),
                    });
                }
                if Instant::now() >= deadline || child.try_wait().ok().flatten().is_some() {
                    return Err(Error::local("Screen did not create a local terminal."));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        })();
        match result {
            Ok(target) => Ok((target, child)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    fn screen_id(&self) -> String {
        format!("{}.{}", self.process.pid, self.name)
    }

    pub fn is_live(&self) -> bool {
        self.process.is_live()
            && screen_endpoint(&self.socket_dir.join(self.screen_id())).is_some_and(|metadata| {
                metadata.dev() == self.device && metadata.ino() == self.inode
            })
    }

    pub fn attach(&self) -> Result<()> {
        use std::io::IsTerminal;
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(Error::usage(
                "Run bridge attach in an interactive terminal.",
            ));
        }
        if !self.is_live() {
            return Err(stale_process());
        }
        let status = Command::new(&self.binary)
            .env("SCREENDIR", &self.socket_dir)
            .args(["-r", &self.screen_id()])
            .status()
            .map_err(|_| Error::local("Could not attach to the Screen terminal."))?;
        if !status.success() {
            return Err(Error::local(
                "Screen could not attach to the selected terminal.",
            ));
        }
        Ok(())
    }

    pub fn stop_owned(&self, child: &mut Child) -> Result<()> {
        if child.id() != self.process.pid {
            return Err(stale_process());
        }
        if child.try_wait().map_err(|_| stale_process())?.is_some() {
            return Ok(());
        }
        self.request_stop()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().map_err(|_| stale_process())?.is_none() {
            if Instant::now() >= deadline {
                return Err(Error::local("The owned Screen session is still running."));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }

    pub fn stop_recovered(&self) -> Result<()> {
        if !self.process.is_live() {
            return Ok(());
        }
        self.request_stop()?;
        self.process.wait_for_exit()
    }

    fn request_stop(&self) -> Result<()> {
        if !self.is_live() {
            return Err(stale_process());
        }
        let status = Command::new(&self.binary)
            .env_clear()
            .env("SCREENDIR", &self.socket_dir)
            .args(["-S", &self.screen_id(), "-X", "quit"])
            .status()
            .map_err(|_| Error::local("Could not stop the owned Screen terminal."))?;
        if !status.success() {
            return Err(Error::local("Screen did not confirm the terminal stop."));
        }
        Ok(())
    }
}

fn screen_endpoint(path: &Path) -> Option<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).ok()?;
    // Apple's Screen 4 uses named FIFOs, while current GNU Screen can use Unix sockets.
    (metadata.uid() == owner_uid()
        && (metadata.file_type().is_socket() || metadata.file_type().is_fifo()))
    .then_some(metadata)
}

fn screen() -> Result<PathBuf> {
    executable(Path::new("screen")).map_err(|_| {
        Error::new(
            5,
            "terminal_unavailable",
            "GNU Screen is required for detached sessions.",
        )
    })
}
