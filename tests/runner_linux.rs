#![cfg(all(feature = "local-runner", target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use veil::runner::{Error, linux::Backend, supervisor::Supervisor};

#[test]
#[ignore = "requires an isolated Linux host with a private delegated subtree"]
fn native_worker_is_confined_and_reaped() {
    let image = std::env::var("VEIL_TEST_IMAGE").expect("operator-provisioned image");
    let root = std::env::var("VEIL_TEST_CGROUP").expect("private cgroup");
    let private = std::env::var("VEIL_TEST_PRIVATE").expect("private synthetic file");
    let digest = blake3::hash(&fs::read("/usr/bin/bwrap").unwrap());
    let runtime = veil::runner::linux::image_digest(Path::new(&image)).unwrap();
    assert!(matches!(
        Backend::open(
            Path::new(&image),
            Path::new(&root),
            digest.as_bytes(),
            &[0; 32]
        ),
        Err(Error::Unavailable)
    ));
    let host = Supervisor::default();
    let lease = host.session().unwrap();
    let backend = Backend::open(
        Path::new(&image),
        Path::new(&root),
        digest.as_bytes(),
        &runtime,
    )
    .unwrap();
    let cancel = AtomicBool::new(false);
    let run = |script: &str| backend.run(&lease, script.as_bytes(), b"42\n", &cancel);
    if std::env::var_os("VEIL_TEST_LOSS").is_some() {
        let _ = run("(while :; do :; done) & wait");
        return;
    }
    let script = format!(
        "{}read -r count; printf 'Rows: %s\\n' \"$count\"; echo warning >&2",
        "echo public >/work/report\n".repeat(300)
    );
    let output = run(&script).expect("real native workload");
    assert_eq!(output.stdout, b"Rows: 42\n");
    assert_eq!(output.stderr, b"warning\n");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let checks = format!(
        "if [[ -r {private} || -e /work/report || -e /proc/1 || -e /dev/tty || -n $HOME || -n $VEIL_BROKER_SOCKET ]]; then exit 1; fi\nif (echo data >/job/main.sh) 2>/work/error; then exit 2; fi\nif (echo data >/dev/tcp/127.0.0.1/1) 2>/work/error; then exit 3; fi\nprintf ok"
    );
    assert_eq!(
        run(&checks.replace("127.0.0.1/1", &format!("127.0.0.1/{port}")))
            .unwrap()
            .stdout,
        b"ok"
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let reads = format!(
        "if read -r data <{private}; then exit 1; fi\nfor fd in 3 4 5 6 7 8 9; do if (echo data >&$fd); then exit 2; fi; done\nprintf ok"
    );
    assert_eq!(run(&reads).unwrap().stdout, b"ok");
    assert_eq!(
        run("printf '%*s' 8388609 x >/work/large").unwrap_err(),
        Error::Failed
    );
    assert_eq!(run("printf '%*s' 65536 x").unwrap().stdout.len(), 65536);
    assert_eq!(
        run("printf '%*s' 65536 x; printf x >&2").unwrap_err(),
        Error::Limit
    );
    let detached = run("(while :; do :; done) & exit 0");
    assert!(!matches!(detached, Err(Error::Uncontained)));
    assert_eq!(
        run("(while :; do :; done) & wait").unwrap_err(),
        Error::Timeout
    );
    assert_eq!(run("exit 2").unwrap_err(), Error::Failed);
    assert_eq!(
        run("while :; do echo oversized; done").unwrap_err(),
        Error::Limit
    );
    assert_eq!(run("while :; do :; done").unwrap_err(), Error::Timeout);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            cancel.store(true, Ordering::Release);
        });
        assert_eq!(run("while :; do :; done").unwrap_err(), Error::Cancelled);
    });
    cancel.store(false, Ordering::Release);
    assert_eq!(run("echo recovered").unwrap().stdout, b"recovered\n");
    let group = Path::new(&root).join("job-0");
    let events = |file: &str, key: &str| -> u64 {
        fs::read_to_string(group.join(file))
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let before = events("pids.events", "max ");
    assert!(run("for ((i=0;i<40;i++)); do (while :; do :; done) & done; wait").is_err());
    assert!(events("pids.events", "max ") > before);
    let before = events("memory.events", "oom_kill ");
    let memory = run(
        "printf -v block '%*s' 2097152 x || exit 1; for ((i=0;i<128;i++)); do data[i]=$block; done",
    );
    assert!(memory.is_err(), "worker exceeded the memory cap");
    eprintln!(
        "memory pressure outcome {:?} events {}",
        memory.err(),
        fs::read_to_string(group.join("memory.events")).unwrap()
    );
    assert!(events("memory.events", "oom_kill ") > before);
    assert_eq!(run("echo recovered").unwrap().stdout, b"recovered\n");
    let populated = || {
        fs::read_to_string(group.join("cgroup.events"))
            .unwrap()
            .lines()
            .any(|l| l == "populated 1")
    };
    std::thread::scope(|scope| {
        let job = scope.spawn(|| run("echo partial; while :; do :; done"));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !populated() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::write(group.join("cgroup.kill"), "1").unwrap();
        assert_eq!(job.join().unwrap().unwrap_err(), Error::Failed);
        assert!(!populated());
    });
    drop(backend);
    let mut service = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "native_worker_is_confined_and_reaped",
        ])
        .env("VEIL_TEST_LOSS", "1")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !populated() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    service.kill().unwrap();
    assert!(!service.wait().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(2);
    while populated() {
        assert!(Instant::now() < deadline, "worker survived supervisor loss");
        std::thread::sleep(Duration::from_millis(5));
    }
    let restarted = Backend::open(
        Path::new(&image),
        Path::new(&root),
        digest.as_bytes(),
        &runtime,
    )
    .unwrap();
    assert_eq!(
        restarted
            .run(&lease, b"echo restarted", b"", &cancel)
            .unwrap()
            .stdout,
        b"restarted\n"
    );
    for index in 0..4 {
        let events =
            fs::read_to_string(Path::new(&root).join(format!("job-{index}/cgroup.events")))
                .unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }
}
