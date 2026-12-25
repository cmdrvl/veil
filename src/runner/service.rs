//! Root owns the inventory, audit and cgroups. The intake process forwards
//! connections only. Every release is checked against live session state.
use super::{
    Error, Response,
    linux::{Backend, disconnected},
    session::{Authority, Channels, Request, Role, Session, read_frame, write_frame},
    supervisor::{Intake, Lease, Supervisor},
};
use crate::{broker_output::BrokerOutputScanner, release::screen_result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: PathBuf,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    project: String,
    generation: u64,
    operator: u32,
    recipient: u32,
    image: PathBuf,
    runtime: String,
    bwrap: String,
    cgroup: PathBuf,
    directory: PathBuf,
    inventory: PathBuf,
    scripts: BTreeMap<String, Entry>,
    facts: BTreeMap<String, Entry>,
}

fn screened(
    scanner: &BrokerOutputScanner,
    output: super::linux::Output,
) -> Result<Response, Error> {
    screen_result(scanner, &output.stdout, &output.stderr).map_err(|_| Error::Withheld)?;
    Ok(Response::Result {
        stdout: String::from_utf8(output.stdout).map_err(|_| Error::Withheld)?,
        stderr: String::from_utf8(output.stderr).map_err(|_| Error::Withheld)?,
    })
}

#[cfg(test)]
#[test]
fn a_scanner_error_withholds_both_channels() {
    let output = super::linux::Output {
        stdout: b"public prefix".to_vec(),
        stderr: vec![b'x'; crate::broker_output::MAX_BROKER_OUTPUT_BYTES + 1],
        spawn: Duration::ZERO,
        capture: Duration::ZERO,
    };
    assert_eq!(
        screened(&BrokerOutputScanner::new(), output).unwrap_err(),
        Error::Withheld
    );
}

fn digest(value: &str) -> Result<[u8; 32], Error> {
    blake3::Hash::from_hex(value)
        .map(|hash| *hash.as_bytes())
        .map_err(|_| Error::Unavailable)
}

fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::Unavailable)
}

fn trusted(path: &Path, directory: bool) -> Result<(), Error> {
    if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
        return Err(Error::Unavailable);
    }
    for parent in path.ancestors() {
        let meta = fs::symlink_metadata(parent).map_err(|_| Error::Unavailable)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 || (parent != path && !meta.is_dir()) {
            return Err(Error::Unavailable);
        }
        if parent == path
            && (directory != meta.is_dir()
                || (!directory && (!meta.is_file() || meta.nlink() != 1)))
        {
            return Err(Error::Unavailable);
        }
    }
    Ok(())
}

fn listener(path: &Path) -> Result<UnixListener, Error> {
    let socket = UnixListener::bind(path).map_err(|_| Error::Unavailable)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).map_err(|_| Error::Unavailable)?;
    Ok(socket)
}

struct Host {
    config: Config,
    root: File,
    authority: Authority,
    channels: Channels,
    backend: Arc<Backend>,
    policy: PathBuf,
    policy_digest: blake3::Hash,
    lease: Lease,
    session: Mutex<Session>,
    scanner: BrokerOutputScanner,
    audit: Mutex<File>,
    stopped: AtomicBool,
}

#[derive(Default)]
#[doc(hidden)]
pub struct Times {
    pub staging: Duration,
    pub authorization: Duration,
    pub spawn: Duration,
    pub capture: Duration,
    pub scan: Duration,
    pub audit: Duration,
    pub receive: Duration,
    pub total: Duration,
}

impl Host {
    fn state(&self) -> Result<MutexGuard<'_, Session>, Error> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        self.lease.healthy()?;
        let mut state = self.session.lock().map_err(|_| Error::Denied)?;
        if !read_policy(&self.policy).is_ok_and(|bytes| blake3::hash(&bytes) == self.policy_digest)
        {
            state.close();
            return Err(Error::Denied);
        }
        Ok(state)
    }

    fn status(&self) -> Result<Response, Error> {
        self.state()?.authorize(&self.authority)?;
        if super::linux::image_digest(&self.config.image)? != self.authority.runtime
            || blake3::hash(&fs::read("/usr/bin/bwrap").map_err(|_| Error::Unavailable)?).as_bytes()
                != &digest(&self.config.bwrap)?
        {
            return Err(Error::Unavailable);
        }
        drop(self.audit_file()?);
        Ok(Response::Ready)
    }

    fn audit_file(&self) -> Result<MutexGuard<'_, File>, Error> {
        let file = self.audit.lock().map_err(|_| Error::AuditFailed)?;
        let meta = file.metadata().map_err(|_| Error::AuditFailed)?;
        if meta.nlink() != 1 || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(Error::AuditFailed);
        }
        Ok(file)
    }

    fn audit(&self, outcome: &str, start: Instant) -> Result<(), Error> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| Error::AuditFailed)?;
        let record = serde_json::json!({
            "event": blake3::hash(&nonce).to_hex().to_string(),
            "contract": "local-runner-v1",
            "outcome": outcome,
            "duration_10ms": start.elapsed().as_millis() / 10
        });
        let mut file = self.audit_file()?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return Err(Error::AuditFailed),
            }
        }
        // One O_DSYNC append commits the whole record before release.
        let line = format!("{record}\n");
        let result = file.write_all(line.as_bytes());
        file.unlock().map_err(|_| Error::AuditFailed)?;
        result.map_err(|_| Error::AuditFailed)
    }

    fn control(&self, message: Request) -> Result<Response, Error> {
        let mut state = self.state()?;
        let auth = &self.authority;
        match message {
            Request::StageV1 { literal } => Ok(Response::Staged {
                script: state.stage(auth, literal)?,
            }),
            Request::Load { snapshot } => self.load(&mut state, &snapshot, None),
            Request::Refresh { snapshot, script } => {
                self.load(&mut state, &snapshot, Some(&script))
            }
            Request::Revoke { script } => {
                state.revoke(auth, &script)?;
                Ok(Response::Revoked)
            }
            Request::Grant {
                snapshot,
                expires_unix,
            } => {
                let item = self
                    .config
                    .facts
                    .get(&snapshot)
                    .ok_or(Error::FactUnavailable)?;
                let grant = state.grant_rows(
                    auth,
                    &self.root,
                    &item.path,
                    &digest(&item.digest)?,
                    expires_unix,
                    now()?,
                )?;
                Ok(Response::Granted { grant })
            }
            Request::RevokeGrant { grant } => {
                state.revoke_grant(auth, &grant)?;
                Ok(Response::Revoked)
            }
            Request::RunV1 { .. } | Request::Status => Err(Error::Denied),
        }
    }

    fn load(
        &self,
        state: &mut Session,
        name: &str,
        replace: Option<&str>,
    ) -> Result<Response, Error> {
        let item = self.config.scripts.get(name).ok_or(Error::Denied)?;
        let script = state.load(
            &self.authority,
            &self.root,
            &item.path,
            &digest(&item.digest)?,
            replace,
        )?;
        Ok(Response::Staged { script })
    }

    fn run(
        &self,
        socket: &mut UnixStream,
        script: &str,
        input: Option<&str>,
        start: Instant,
        timings: &mut Times,
    ) -> Result<(), Error> {
        let authorized = Instant::now();
        let (pin, bytes) = {
            let mut state = self.state()?;
            (
                state.pin(&self.authority, script)?,
                state.input(&self.authority, input, now()?)?,
            )
        };
        timings.authorization = authorized.elapsed();
        let output = self.backend.execute(
            &self.lease,
            pin.bytes(),
            &bytes,
            &self.stopped,
            Some(socket),
        )?;
        timings.spawn = output.spawn;
        timings.capture = output.capture;
        let scan = Instant::now();
        let result = screened(&self.scanner, output);
        timings.scan = scan.elapsed();
        let result = result?;
        let audit = Instant::now();
        self.audit("screened", start)?;
        timings.audit = audit.elapsed();
        let state = self.state()?;
        state.release(&self.authority, &pin)?;
        if state.input(&self.authority, input, now()?)? != bytes {
            return Err(Error::Denied);
        }
        if self.stopped.load(Ordering::Acquire) || disconnected(socket) {
            return Err(Error::Cancelled);
        }
        // Serialize the complete transfer with revocation.
        write_frame(socket, &result)
    }

    fn exchange(&self, role: Role, mut socket: UnixStream, times: &mut Times) {
        let start = Instant::now();
        let result = (|| {
            self.channels.authenticate(&socket, role)?;
            let message: Request = read_frame(&mut socket)?;
            message.check_role(role)?;
            if matches!(message, Request::Status) {
                let response = self.status().unwrap_or_else(|error| Response::Refused {
                    code: error.code().into(),
                });
                return write_frame(&mut socket, &response);
            }
            if let Request::RunV1 { script, input } = message {
                return self.run(&mut socket, &script, input.as_deref(), start, times);
            }
            self.deliver_control(&mut socket, message, start)
        })();
        if let Err(mut error) = result {
            let audit = Instant::now();
            if error != Error::AuditFailed && self.audit(error.code(), start).is_err() {
                error = Error::AuditFailed;
            }
            times.audit = audit.elapsed();
            if error != Error::Cancelled {
                let _ = write_frame(
                    &mut socket,
                    &Response::Refused {
                        code: error.code().to_owned(),
                    },
                );
            }
        }
    }

    fn deliver_control(
        &self,
        socket: &mut UnixStream,
        message: Request,
        start: Instant,
    ) -> Result<(), Error> {
        let response = self.control(message)?;
        self.audit("control", start)?;
        write_frame(socket, &response)
    }

    fn supervise(&self, mut intake: Intake) -> Result<(), Error> {
        std::thread::scope(|scope| {
            let mut connections = Vec::new();
            let result = loop {
                connections
                    .retain(|thread: &std::thread::ScopedJoinHandle<'_, ()>| !thread.is_finished());
                match intake.receive() {
                    Ok(None) => continue,
                    Ok(Some((role, socket))) if connections.len() < 16 => {
                        connections.push(
                            scope.spawn(move || self.exchange(role, socket, &mut Times::default())),
                        );
                    }
                    Ok(Some((_, mut socket))) => {
                        let _ = write_frame(
                            &mut socket,
                            &Response::Refused {
                                code: Error::Busy.code().to_owned(),
                            },
                        );
                    }
                    Err(error) => break Err(error),
                }
            };
            self.stopped.store(true, Ordering::Release);
            if let Ok(mut state) = self.session.lock() {
                state.close();
            }
            result
        })
    }
}

fn read_policy(path: &Path) -> Result<Vec<u8>, Error> {
    trusted(path, false)?;
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| Error::Unavailable)?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    if bytes.len() > 65536 {
        return Err(Error::Unavailable);
    }
    Ok(bytes)
}

fn config(path: &Path) -> Result<(PathBuf, blake3::Hash, Config), Error> {
    let bytes = read_policy(path)?;
    let config: Config = serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)?;
    trusted(&config.directory, true)?;
    trusted(&config.inventory, true)?;
    Ok((path.to_owned(), blake3::hash(&bytes), config))
}

fn open_host(
    (policy, policy_digest, config): (PathBuf, blake3::Hash, Config),
    backend: Arc<Backend>,
    supervisor: &Supervisor,
) -> Result<Host, Error> {
    let channels = Channels {
        operator: config.operator,
        recipient: config.recipient,
        service: 0,
    };
    channels.role(Some(config.operator))?;
    let authority = Authority {
        recipient: config.recipient,
        project: config.project.clone(),
        generation: config.generation,
        runtime: digest(&config.runtime)?,
    };
    let lease = supervisor.session()?;
    let root = File::open(&config.inventory).map_err(|_| Error::Unavailable)?;
    let audit = OpenOptions::new()
        .append(true)
        .create_new(true)
        .custom_flags(libc::O_DSYNC)
        .mode(0o600)
        .open(config.directory.join("audit.jsonl"))
        .map_err(|_| Error::Unavailable)?;
    // Reserve blocks ahead of the first append, keeping the logical file
    // empty. A failed reservation must fail startup before accepting work.
    rustix::fs::fallocate(
        &audit,
        rustix::fs::FallocateFlags::KEEP_SIZE,
        0,
        1024 * 1024,
    )
    .map_err(|_| Error::AuditFailed)?;
    Ok(Host {
        session: Mutex::new(Session::new(authority.clone())?),
        lease,
        policy,
        policy_digest,
        config,
        authority,
        root,
        channels,
        backend,
        scanner: BrokerOutputScanner::new(),
        audit: Mutex::new(audit),
        stopped: AtomicBool::new(false),
    })
}

fn start(host: Host) -> Result<(Host, Intake), Error> {
    let start = Instant::now();
    let check = host
        .backend
        .run(&host.lease, b"printf ready", b"", &host.stopped)
        .map_err(|error| {
            if error == Error::Uncontained {
                error
            } else {
                Error::Unavailable
            }
        })?;
    if check.stdout != b"ready" || !check.stderr.is_empty() {
        return Err(Error::Unavailable);
    }
    host.audit("startup", start)?;
    let operator = listener(&host.config.directory.join("operator.sock"))?;
    let recipient = listener(&host.config.directory.join("recipient.sock"))?;
    Ok((host, Intake::start(operator, recipient)?))
}

/// Benchmark a real service with distinct operator and recipient processes.
#[doc(hidden)]
pub struct Benchmark {
    host: Host,
    intake: Intake,
    grant: String,
}

impl Benchmark {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let cfg = config(path)?;
        let item = &cfg.2;
        let backend = Backend::open(
            &item.image,
            &item.cgroup,
            &digest(&item.bwrap)?,
            &digest(&item.runtime)?,
        )?;
        let (host, intake) = start(open_host(cfg, Arc::new(backend), &Supervisor::default())?)?;
        Ok(Self {
            host,
            intake,
            grant: String::new(),
        })
    }

    fn exchange(
        &mut self,
        role: Role,
        message: &Request,
        times: &mut Times,
    ) -> Result<std::process::Output, Error> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let directory = &self.host.config.directory;
        let mut command = match role {
            Role::Operator => {
                let mut command =
                    Command::new(std::env::current_exe().map_err(|_| Error::Unavailable)?);
                command
                    .env_clear()
                    .arg("bench-operator")
                    .arg(directory.join("operator.sock"));
                command
                    .uid(self.host.config.operator)
                    .gid(self.host.config.operator);
                command
            }
            Role::Recipient => {
                let mut command = Command::new("/bin/bash");
                command
                    .env_clear()
                    .arg(std::env::var_os("VEIL_TEST_SHELL").ok_or(Error::Unavailable)?)
                    .arg("--request")
                    .arg(std::env::var_os("VEIL_TEST_CLIENT").ok_or(Error::Unavailable)?);
                command.env("VEIL_RUNNER_SOCKET", directory.join("recipient.sock"));
                command
                    .uid(self.host.config.recipient)
                    .gid(self.host.config.recipient);
                command
            }
        };
        let mut child = command
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let bytes = serde_json::to_vec(message).map_err(|_| Error::Invalid)?;
        child
            .stdin
            .take()
            .ok_or(Error::Failed)?
            .write_all(&bytes)
            .map_err(|_| Error::Failed)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some((listener, socket)) = self.intake.receive()? {
                if listener != role {
                    return Err(Error::Denied);
                }
                self.host.exchange(listener, socket, times);
                break;
            }
            if Instant::now() >= deadline {
                return Err(Error::Cancelled);
            }
        }
        let receive = Instant::now();
        let output = child.wait_with_output().map_err(|_| Error::Failed)?;
        times.receive = receive.elapsed();
        Ok(output)
    }

    fn control(&mut self, request: Request) -> Result<Response, Error> {
        let output = self.exchange(Role::Operator, &request, &mut Times::default())?;
        if !output.status.success() || !output.stderr.is_empty() {
            return Err(Error::Failed);
        }
        let response: Response = super::session::decode(&output.stdout)?;
        response.validate(&request)?;
        Ok(response)
    }

    pub fn grant(&mut self) -> Result<(), Error> {
        let Response::Granted { grant } = self.control(Request::Grant {
            snapshot: "rows".to_owned(),
            expires_unix: now()? + 3600,
        })?
        else {
            return Err(Error::Failed);
        };
        self.grant = grant;
        Ok(())
    }

    pub fn load(&mut self, name: &str) -> Result<String, Error> {
        let Response::Staged { script } = self.control(Request::Load {
            snapshot: name.to_owned(),
        })?
        else {
            return Err(Error::Failed);
        };
        Ok(script)
    }

    pub fn revoke(&mut self, script: &str) -> Result<(), Error> {
        self.control(Request::Revoke {
            script: script.to_owned(),
        })?;
        Ok(())
    }

    pub fn trial(
        &mut self,
        name: &str,
        pin: Option<&str>,
        expected: Result<usize, Error>,
    ) -> Result<Times, Error> {
        let mut times = Times::default();
        let start = Instant::now();
        let loaded;
        let handle = if let Some(pin) = pin {
            pin
        } else {
            loaded = self.load(name)?;
            times.staging = start.elapsed();
            &loaded
        };
        let request = Request::RunV1 {
            script: handle.to_owned(),
            input: Some(self.grant.clone()),
        };
        let output = self.exchange(Role::Recipient, &request, &mut times)?;
        times.total = start.elapsed();
        match expected {
            Err(error)
                if output.status.code() == Some(1)
                    && output.stdout.is_empty()
                    && output.stderr == format!("{}\n", error.code()).as_bytes() =>
            {
                Ok(times)
            }
            Ok(n)
                if output.status.success()
                    && output.stdout.len() == n
                    && output.stderr.is_empty()
                    && (n == 0
                        || output
                            .stdout
                            .strip_suffix(b"Rows: 42")
                            .is_some_and(|padding| padding.iter().all(|&byte| byte == b' '))) =>
            {
                Ok(times)
            }
            _ => Err(Error::Failed),
        }
    }
}

pub fn serve(paths: &[std::ffi::OsString]) -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::Denied);
    }
    if paths.is_empty() || paths.len() > 16 {
        return Err(Error::Invalid);
    }
    let configs = paths
        .iter()
        .map(|path| config(Path::new(path)))
        .collect::<Result<Vec<_>, _>>()?;
    let first = &configs[0].2;
    if configs.iter().any(|(_, _, item)| {
        item.cgroup != first.cgroup
            || item.image != first.image
            || item.bwrap != first.bwrap
            || item.runtime != first.runtime
    }) {
        return Err(Error::Unavailable);
    }
    let backend = Arc::new(Backend::open(
        &first.image,
        &first.cgroup,
        &digest(&first.bwrap)?,
        &digest(&first.runtime)?,
    )?);
    let supervisor = Supervisor::default();
    let mut services = Vec::new();
    for config in configs {
        services.push(start(open_host(config, backend.clone(), &supervisor)?)?);
    }
    std::thread::scope(|scope| {
        let sessions = services
            .into_iter()
            .map(|(host, intake)| scope.spawn(move || host.supervise(intake)))
            .collect::<Vec<_>>();
        for session in sessions {
            session.join().map_err(|_| Error::Uncontained)??;
        }
        Ok(())
    })
}
