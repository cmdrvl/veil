//! Linux x86-64 backend. The trusted launcher joins the job before it
//! starts Bubblewrap. No worker-supplied string is part of its command line.
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{
    Error,
    supervisor::{Job, Lease},
};
use rustix::fs::{MemfdFlags, OFlags, SealFlags, fcntl_add_seals, fcntl_setfl, memfd_create};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

const BWRAP: &str = "/usr/bin/bwrap";
const LIMIT: usize = super::MAX_RESULT;
const WALL: Duration = Duration::from_secs(5);
const JOBS: usize = 4;

pub struct Backend {
    image: PathBuf,
    groups: Vec<PathBuf>,
    policy: File,
    _lock: File,
}

#[derive(Debug)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub(super) spawn: Duration,
    pub(super) capture: Duration,
}

fn regular_owned(path: &Path) -> Result<(), Error> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn trusted_directory(path: &Path) -> Result<(), Error> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}

pub fn image_digest(image: &Path) -> Result<[u8; 32], Error> {
    for parent in image.ancestors() {
        trusted_directory(parent)?;
    }
    let mut pending = vec![image.to_owned()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).map_err(|_| Error::Unavailable)? {
            let path = entry.map_err(|_| Error::Unavailable)?.path();
            if path.is_dir() {
                trusted_directory(&path)?;
                pending.push(path);
            } else {
                regular_owned(&path)?;
                files.push(path);
            }
        }
    }
    regular_owned(&image.join("bin/bash"))?;
    files.sort();
    let mut digest = blake3::Hasher::new();
    for file in files {
        let name = file
            .strip_prefix(image)
            .map_err(|_| Error::Unavailable)?
            .as_os_str()
            .as_encoded_bytes();
        digest.update(&(name.len() as u64).to_be_bytes());
        digest.update(name);
        let mut source = File::open(file).map_err(|_| Error::Unavailable)?;
        let mut content = blake3::Hasher::new();
        std::io::copy(&mut source, &mut content).map_err(|_| Error::Unavailable)?;
        digest.update(content.finalize().as_bytes());
    }
    Ok(*digest.finalize().as_bytes())
}

fn control(path: &Path, key: &str, value: &str) -> Result<(), Error> {
    let mut file = File::options()
        .write(true)
        .open(path.join(key))
        .map_err(|_| Error::Unavailable)?;
    file.write_all(value.as_bytes())
        .map_err(|_| Error::Unavailable)
}

fn empty(group: &Path) -> Result<bool, Error> {
    let events = fs::read_to_string(group.join("cgroup.events")).map_err(|_| Error::Uncontained)?;
    match events.lines().find(|line| line.starts_with("populated ")) {
        Some("populated 0") => Ok(true),
        Some("populated 1") => Ok(false),
        _ => Err(Error::Uncontained),
    }
}

fn clear(group: &Path) -> Result<(), Error> {
    control(group, "cgroup.kill", "1").map_err(|_| Error::Uncontained)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !empty(group)? {
        if Instant::now() >= deadline {
            return Err(Error::Uncontained);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

fn finish_job(job: Job, group: &Path, result: Result<Output, Error>) -> Result<Output, Error> {
    // capture has already waited for clean EOF, the leader and an empty
    // subtree. A successful job needs no second kill of that empty group.
    if !empty(group)? {
        clear(group)?;
        return Err(Error::Uncontained);
    }
    if matches!(result, Err(Error::Uncontained)) {
        return Err(Error::Uncontained);
    }
    job.reaped();
    result
}

#[cfg(test)]
#[test]
fn failed_cleanup_quarantines_the_supervisor_even_after_success() {
    let host = super::supervisor::Supervisor::default();
    let lease = host.session().unwrap();
    let output = Output {
        stdout: b"partial".to_vec(),
        stderr: Vec::new(),
        spawn: Duration::ZERO,
        capture: Duration::ZERO,
    };
    // A missing kernel control file must never be treated as an empty group.
    let result = finish_job(lease.job().unwrap(), Path::new("/dev/null"), Ok(output));
    assert_eq!(result.unwrap_err(), Error::Uncontained);
    assert!(matches!(lease.job(), Err(Error::Uncontained)));
    assert!(matches!(host.session(), Err(Error::Uncontained)));
}

impl Backend {
    /// The host pre-provisions a private cgroup subtree and a read-only image.
    /// The image inventory and executable digests are trusted configuration.
    pub fn open(
        image: &Path,
        root: &Path,
        bwrap_digest: &[u8; 32],
        runtime: &[u8; 32],
    ) -> Result<Self, Error> {
        let binary = Path::new(BWRAP);
        regular_owned(binary)?;
        if blake3::hash(&fs::read(binary).map_err(|_| Error::Unavailable)?).as_bytes()
            != bwrap_digest
        {
            return Err(Error::Unavailable);
        }
        let image = image.canonicalize().map_err(|_| Error::Unavailable)?;
        if image == Path::new("/") || !root.starts_with("/sys/fs/cgroup") {
            return Err(Error::Unavailable);
        }
        let root = root.canonicalize().map_err(|_| Error::Unavailable)?;
        if root.parent() != Some(Path::new("/sys/fs/cgroup")) {
            return Err(Error::Unavailable);
        }
        if !root
            .file_name()
            .is_some_and(|s| s.to_string_lossy().starts_with("veil-"))
        {
            return Err(Error::Unavailable);
        }
        let meta = fs::metadata(&root).map_err(|_| Error::Unavailable)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(Error::Unavailable);
        }
        let lock = File::open(&root).map_err(|_| Error::Unavailable)?;
        lock.try_lock().map_err(|_| Error::Busy)?;
        if image_digest(&image)? != *runtime {
            return Err(Error::Unavailable);
        }
        // Reconcile all slots before admitting any session.
        let mut groups = Vec::new();
        for slot in 0..JOBS {
            let group = root.join(format!("job-{slot}"));
            if !group.exists() {
                fs::create_dir(&group).map_err(|_| Error::Unavailable)?;
            }
            clear(&group)?;
            control(&group, "memory.max", "134217728")?;
            control(&group, "memory.swap.max", "0")?;
            control(&group, "memory.oom.group", "1")?;
            control(&group, "pids.max", "32")?;
            groups.push(group);
        }
        Ok(Self {
            image,
            groups,
            policy: sealed(&filter()?)?,
            _lock: lock,
        })
    }

    pub fn run(
        &self,
        lease: &Lease,
        script: &[u8],
        input: &[u8],
        cancelled: &AtomicBool,
    ) -> Result<Output, Error> {
        self.execute(lease, script, input, cancelled, None)
    }

    pub(super) fn execute(
        &self,
        lease: &Lease,
        script: &[u8],
        input: &[u8],
        cancelled: &AtomicBool,
        client: Option<&std::os::unix::net::UnixStream>,
    ) -> Result<Output, Error> {
        let job = lease.job()?;
        let mut selected = None;
        for group in &self.groups {
            let lock = File::open(group).map_err(|_| Error::Uncontained)?;
            if lock.try_lock().is_ok() {
                selected = Some((group, lock));
                break;
            }
        }
        let Some((group, _lock)) = selected else {
            job.reaped();
            return Err(Error::Busy);
        };
        if !empty(group)? {
            return Err(Error::Uncontained);
        }
        let result = self.launch(group, script, input, cancelled, client);
        finish_job(job, group, result)
    }

    fn launch(
        &self,
        group: &Path,
        script: &[u8],
        input: &[u8],
        cancelled: &AtomicBool,
        client: Option<&std::os::unix::net::UnixStream>,
    ) -> Result<Output, Error> {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if script.len() > super::session::MAX_SCRIPT || input.len() > 21 {
            return Err(Error::Limit);
        }
        let start = Instant::now();
        let script = sealed(script)?;
        let input = sealed(input)?;
        let mut command = Command::new("/bin/sh");
        command.env_clear()
            .arg("-c")
            .arg("printf '%s\\n' \"$$\" > \"$1\" || exit 125; exec 3<\"$2\" 4<\"$3\" || exit 125; shift 3; exec \"$@\"")
            .arg("veil-launch")
            .arg(group.join("cgroup.procs"))
            .arg(descriptor(&script))
            .arg(descriptor(&self.policy))
            .arg(BWRAP)
            .args(["--unshare-all", "--unshare-user", "--disable-userns", "--new-session", "--die-with-parent",
                "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/bin", "--setenv", "LC_ALL", "C",
                "--ro-bind"]).arg(&self.image).arg("/")
            .args(["--ro-bind-data", "3", "/job/main.sh", "--size", "8388608", "--tmpfs", "/work",
                "--chdir", "/work", "--seccomp", "4", "--", "/bin/bash", "--noprofile", "--norc", "/job/main.sh"])
            .stdin(Stdio::from(input)).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|_| Error::Unavailable)?;
        let spawn = start.elapsed();
        let result = capture(&mut child, group, cancelled, client);
        if result.is_err() {
            let _ = child.kill();
            clear(group)?;
        }
        child.wait().map_err(|_| Error::Uncontained)?;
        result.map(|mut output| {
            output.spawn = spawn;
            output.capture = start.elapsed() - spawn;
            output
        })
    }
}

fn descriptor(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

fn sealed(bytes: &[u8]) -> Result<File, Error> {
    let mut file = File::from(
        memfd_create("veil", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .map_err(|_| Error::Unavailable)?,
    );
    file.write_all(bytes).map_err(|_| Error::Unavailable)?;
    file.rewind().map_err(|_| Error::Unavailable)?;
    fcntl_add_seals(
        &file,
        SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
    )
    .map_err(|_| Error::Unavailable)?;
    Ok(file)
}
/// Read both pipes under the same cap. A finished leader with a still-open
/// pipe or a surviving descendant cannot commit a result.
fn capture(
    child: &mut Child,
    group: &Path,
    cancelled: &AtomicBool,
    client: Option<&std::os::unix::net::UnixStream>,
) -> Result<Output, Error> {
    let mut stdout = child.stdout.take().ok_or(Error::Failed)?;
    let mut stderr = child.stderr.take().ok_or(Error::Failed)?;
    fcntl_setfl(&stdout, OFlags::NONBLOCK).map_err(|_| Error::Failed)?;
    fcntl_setfl(&stderr, OFlags::NONBLOCK).map_err(|_| Error::Failed)?;
    let mut output = Output {
        stdout: Vec::new(),
        stderr: Vec::new(),
        spawn: Duration::ZERO,
        capture: Duration::ZERO,
    };
    let deadline = Instant::now() + WALL;
    let mut done = [false; 2];
    let mut buffer = [0; 8192];
    loop {
        if cancelled.load(Ordering::Acquire) || client.is_some_and(disconnected) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let mut progress = false;
        for (index, (pipe, bytes)) in [
            (&mut stdout as &mut dyn Read, &mut output.stdout),
            (&mut stderr as &mut dyn Read, &mut output.stderr),
        ]
        .into_iter()
        .enumerate()
        {
            if done[index] {
                continue;
            }
            match pipe.read(&mut buffer) {
                Ok(0) => done[index] = true,
                Ok(n) => {
                    bytes.extend_from_slice(&buffer[..n]);
                    progress = true;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(Error::Failed),
            }
        }
        if output.stdout.len() + output.stderr.len() > LIMIT {
            return Err(Error::Limit);
        }
        if let Some(status) = child.try_wait().map_err(|_| Error::Failed)? {
            if !status.success() {
                return Err(Error::Failed);
            }
            if done == [true, true] && empty(group)? {
                return Ok(output);
            }
        }
        if !progress {
            use rustix::event::{PollFd, PollFlags, Timespec, poll};
            // Let the kernel wake us for output instead of sleeping once per
            // pipe buffer. Keep a short bound for cancellation and teardown.
            let mut pipes = [
                PollFd::new(&stdout, PollFlags::IN),
                PollFd::new(&stderr, PollFlags::IN),
            ];
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000,
            };
            match done {
                [true, true] => std::thread::sleep(Duration::from_micros(100)),
                [true, false] => {
                    poll(&mut pipes[1..], Some(&timeout)).map_err(|_| Error::Failed)?;
                }
                [false, true] => {
                    poll(&mut pipes[..1], Some(&timeout)).map_err(|_| Error::Failed)?;
                }
                [false, false] => {
                    poll(&mut pipes, Some(&timeout)).map_err(|_| Error::Failed)?;
                }
            }
        }
    }
}

pub(super) fn disconnected(client: &std::os::unix::net::UnixStream) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(client, PollFlags::HUP)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    !matches!(poll(&mut fds, Some(&timeout)), Ok(0))
}

/// A minimal Bash image needs file, memory, signal and process primitives.
/// No sockets, IPC, mounts, tracing, device control or privilege changes.
fn filter() -> Result<Vec<u8>, Error> {
    use libc::*;
    let allowed = [
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_close,
        SYS_fstat,
        SYS_newfstatat,
        SYS_stat,
        SYS_lstat,
        SYS_statx,
        SYS_lseek,
        SYS_pread64,
        SYS_openat,
        SYS_access,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_getcwd,
        SYS_chdir,
        SYS_getdents64,
        SYS_readlink,
        SYS_readlinkat,
        SYS_mkdir,
        SYS_mkdirat,
        SYS_unlink,
        SYS_unlinkat,
        SYS_rename,
        SYS_renameat,
        SYS_umask,
        SYS_brk,
        SYS_mmap,
        SYS_mprotect,
        SYS_munmap,
        SYS_mremap,
        SYS_madvise,
        SYS_arch_prctl,
        SYS_set_tid_address,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_getpid,
        SYS_getppid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_getgroups,
        SYS_getpgrp,
        SYS_getpgid,
        SYS_getsid,
        SYS_setpgid,
        SYS_dup,
        SYS_dup2,
        SYS_dup3,
        SYS_fcntl,
        SYS_pipe,
        SYS_pipe2,
        SYS_clone,
        SYS_fork,
        SYS_vfork,
        SYS_execve,
        SYS_wait4,
        SYS_waitid,
        SYS_exit,
        SYS_exit_group,
        SYS_getrlimit,
        SYS_prlimit64,
        SYS_getrusage,
        SYS_clock_gettime,
        SYS_gettimeofday,
        SYS_nanosleep,
        SYS_clock_nanosleep,
        SYS_times,
        SYS_getrandom,
        SYS_uname,
        SYS_futex,
        SYS_poll,
        SYS_ppoll,
        SYS_pselect6,
        SYS_select,
        SYS_sched_yield,
        SYS_sched_getaffinity,
        SYS_sysinfo,
        SYS_restart_syscall,
    ];
    let rules = allowed
        .into_iter()
        .map(|number| (number, Vec::new()))
        .collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(EPERM as u32),
        SeccompAction::Allow,
        TargetArch::x86_64,
    )
    .map_err(|_| Error::Unavailable)?;
    let program: BpfProgram = filter.try_into().map_err(|_| Error::Unavailable)?;
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for instruction in program {
        bytes.extend(instruction.code.to_ne_bytes());
        bytes.push(instruction.jt);
        bytes.push(instruction.jf);
        bytes.extend(instruction.k.to_ne_bytes());
    }
    Ok(bytes)
}
