#![cfg(feature = "local-runner")]
use std::io::Write;
use std::os::unix::net::UnixStream;
use veil::runner::{
    Error, Response,
    session::{MAX_FRAME, Request, Role, decode, read_frame},
};

#[test]
fn malformed_requests_and_partial_responses_are_never_accepted() {
    for data in [
        r#"{"op":"stage_v1","literal":"a","literal":"b"}"#,
        r#"{"op":"run_v1","script":"a","input":null,"cwd":"/"}"#,
        r#"{"op":"run_v1","script":"a","argv":[]}"#,
        r#"{"op":"run_v1","script":"a","allow":true}"#,
    ] {
        assert!(decode::<Request>(data.as_bytes()).is_err());
    }
    let request = Request::RunV1 {
        script: "unknown".into(),
        input: None,
    };
    let control = Request::Grant {
        snapshot: "private".into(),
        expires_unix: 123,
    };
    assert_eq!(control.check_role(Role::Recipient), Err(Error::Denied));
    for result in [
        Response::Result {
            stdout: "x".repeat(65536),
            stderr: "x".into(),
        },
        Response::Result {
            stdout: "\0".into(),
            stderr: String::new(),
        },
        Response::Refused {
            code: "raw-data".into(),
        },
    ] {
        assert_eq!(result.validate(&request), Err(Error::Invalid));
    }
    for prefix in [0, MAX_FRAME as u32 + 1, 123] {
        let (mut client, mut service) = UnixStream::pair().unwrap();
        service.write_all(&prefix.to_be_bytes()).unwrap();
        service.write_all(b"{}").unwrap();
        drop(service);
        assert!(read_frame::<Response>(&mut client).is_err());
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use serde_json::{Value, json};
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, process::CommandExt},
        path::{Path, PathBuf},
        process::{Child, Command, Output, Stdio},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    struct Service(Child);
    impl Drop for Service {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_service(dir: &Path, other: &Path) -> Service {
        let service = Service(
            Command::new(env!("CARGO_BIN_EXE_veil-runner"))
                .arg("serve")
                .arg(dir.join("policy.json"))
                .arg(other.join("policy.json"))
                .env_clear()
                .spawn()
                .unwrap(),
        );
        wait_for(|| dir.join("recipient.sock").exists() && other.join("recipient.sock").exists());
        service
    }

    fn wait_for(predicate: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !predicate() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn doctor(dir: &Path, expected: &str) {
        let audit = dir.join("audit.jsonl");
        let before = fs::metadata(&audit).unwrap().len();
        let output = Command::new(std::env::var("VEIL_TEST_DOCTOR").unwrap())
            .args(["doctor", "local-runner", "--json", "--socket"])
            .arg(dir.join("operator.sock"))
            .uid(1)
            .gid(1)
            .env_clear()
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["local_runner"]["status"], expected);
        assert_eq!(output.status.success(), expected == "ready");
        assert_eq!(fs::metadata(audit).unwrap().len(), before);
    }

    fn client(dir: &Path, request: Value) -> Child {
        let mut child = Command::new("/bin/bash")
            .arg(std::env::var("VEIL_TEST_SHELL").unwrap())
            .arg("--request")
            .arg(std::env::var("VEIL_TEST_CLIENT").unwrap())
            .env_clear()
            .env("VEIL_RUNNER_SOCKET", dir.join("recipient.sock"))
            .uid(65534)
            .gid(65534)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.to_string().as_bytes())
            .unwrap();
        child
    }

    fn request(dir: &Path, message: Value) -> Output {
        client(dir, message).wait_with_output().unwrap()
    }

    fn control(dir: &Path, message: Value) -> Value {
        let mut process = Command::new("/usr/bin/python3")
            .args([
                "-c",
                r#"
import socket,sys,struct
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
data=sys.stdin.buffer.read()
s.sendall(struct.pack(">I",len(data))+data)
s.shutdown(socket.SHUT_WR)
response=s.makefile("rb").read()
assert len(response)==4+struct.unpack(">I", response[:4])[0]
sys.stdout.buffer.write(response[4:])
"#,
            ])
            .arg(dir.join("operator.sock"))
            .uid(1)
            .gid(1)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        process
            .stdin
            .take()
            .unwrap()
            .write_all(message.to_string().as_bytes())
            .unwrap();
        let response = process.wait_with_output().unwrap();
        assert!(response.status.success());
        serde_json::from_slice(&response.stdout).unwrap()
    }

    fn stage(dir: &Path, literal: &str) -> String {
        let output = request(dir, json!({"op":"stage_v1","literal":literal}));
        assert!(
            output.status.success(),
            "stage failed with {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["script"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn run(script: &str, input: Option<&str>) -> Value {
        json!({"op":"run_v1","script":script,"input":input})
    }

    fn denied(output: Output, code: &str) {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, format!("{code}\n").as_bytes());
    }

    fn active(group: &Path) -> usize {
        (0..4)
            .filter(|slot| {
                fs::read_to_string(group.join(format!("job-{slot}/cgroup.events")))
                    .unwrap()
                    .lines()
                    .any(|l| l == "populated 1")
            })
            .count()
    }

    fn partial_response(dir: &Path) {
        let endpoint = dir.join("partial.sock");
        let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o666)).unwrap();
        let mut receiver = Command::new("/bin/bash")
            .arg(std::env::var("VEIL_TEST_SHELL").unwrap())
            .arg("--request")
            .arg(std::env::var("VEIL_TEST_CLIENT").unwrap())
            .env_clear()
            .env("VEIL_RUNNER_SOCKET", &endpoint)
            .uid(65534)
            .gid(65534)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        receiver
            .stdin
            .take()
            .unwrap()
            .write_all(run(&"0".repeat(64), None).to_string().as_bytes())
            .unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let _: Request = read_frame(&mut server).unwrap();
        server.write_all(&100u32.to_be_bytes()).unwrap();
        server
            .write_all(br#"{"op":"result","stdout":"PRIVATE-ROWS-CANARY"#)
            .unwrap();
        drop(server);
        denied(receiver.wait_with_output().unwrap(), "run_invalid");
    }

    fn later_read(dir: &Path) {
        let path = dir.join("inventory/rows");
        let message = json!({
            "session_id":"plain-shell", "cwd":dir, "hook_event_name":"PreToolUse",
            "tool_name":"Read", "tool_input":{"file_path":path}
        });
        let mut hook = Command::new(std::env::var("VEIL_TEST_DOCTOR").unwrap())
            .env_clear()
            .current_dir(dir)
            .env(
                "HOME",
                std::env::var_os("HOME").expect("hook requires the test host account home"),
            )
            .env("VEIL_PROTECTED", &path)
            .env("VEIL_AUDIT_LOG", "false")
            .env("VEIL_POLICY", "deny")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        hook.stdin
            .take()
            .unwrap()
            .write_all(message.to_string().as_bytes())
            .unwrap();
        let output = hook.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "hook exit status {}",
            output.status
        );
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("PRIVATE-ROWS-CANARY"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE-ROWS-CANARY"));
    }

    fn outcome(case: &str, start: Instant) {
        println!(
            "{case} local-runner-v1 passed duration_10ms={}",
            start.elapsed().as_millis() / 10
        );
    }

    fn fixture() -> (PathBuf, PathBuf) {
        let dir = PathBuf::from(format!("/var/lib/veil-protocol-{}", std::process::id()));
        let group = PathBuf::from(std::env::var("VEIL_TEST_CGROUP").unwrap());
        let image = PathBuf::from(std::env::var("VEIL_TEST_IMAGE").unwrap());
        fs::create_dir(&dir).unwrap();
        let inventory = dir.join("inventory");
        fs::create_dir(&inventory).unwrap();
        fs::set_permissions(&inventory, fs::Permissions::from_mode(0o700)).unwrap();
        let rows = "PRIVATE-ROWS-CANARY\n".repeat(42);
        let script = "read -r n; printf 'Rows: %s\\n' \"$n\"; echo warning >&2";
        fs::write(inventory.join("rows"), &rows).unwrap();
        fs::write(inventory.join("report"), script).unwrap();
        let policy = json!({
            "project":"protocol","generation":1,"operator":1,"recipient":65534,
            "image":image,"cgroup":group,"directory":dir,"inventory":inventory,
            "runtime":blake3::Hash::from_bytes(veil::runner::linux::image_digest(&image).unwrap()).to_hex().to_string(),
            "bwrap":blake3::hash(&fs::read("/usr/bin/bwrap").unwrap()).to_hex().to_string(),
            "scripts":{"report":{"path":"report","digest":blake3::hash(script.as_bytes()).to_hex().to_string()}},
            "facts":{"rows":{"path":"rows","digest":blake3::hash(rows.as_bytes()).to_hex().to_string()}}
        });
        fs::write(dir.join("policy.json"), policy.to_string()).unwrap();
        (dir, group)
    }

    #[test]
    #[ignore = "requires isolated, provisioned Linux cgroups and distinct host identities"]
    fn authenticated_shell_and_service() {
        let start = Instant::now();
        let (dir, group) = fixture();
        denied(request(&dir, run(&"0".repeat(64), None)), "run_unavailable");
        partial_response(&dir);
        outcome("R4a-transport", start);
        let other = dir.join("second");
        fs::create_dir(&other).unwrap();
        let mut policy: Value =
            serde_json::from_slice(&fs::read(dir.join("policy.json")).unwrap()).unwrap();
        policy["directory"] = json!(other);
        policy["project"] = json!("second");
        fs::write(other.join("policy.json"), policy.to_string()).unwrap();
        let mut service = start_service(&dir, &other);
        doctor(&dir, "ready");
        denied(request(&dir, json!({"op":"status"})), "run_denied");
        let literal = stage(&dir, &format!("{}printf 'public\\n'", ":\n".repeat(300)));
        for _ in 0..2 {
            let output = request(&dir, run(&literal, None));
            assert!(output.status.success());
            assert_eq!(output.stdout, b"public\n");
            assert!(output.stderr.is_empty());
        }
        denied(request(&other, run(&literal, None)), "run_stale");
        let second = stage(&other, "printf second");
        denied(
            request(
                &dir,
                json!({"op":"run_v1","script":literal,"marker":"trusted"}),
            ),
            "run_invalid",
        );
        outcome("R4a-public-replay", start);
        let loaded = control(&dir, json!({"op":"load","snapshot":"report"}));
        let report = loaded["script"].as_str().unwrap();
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let issue = |expires| json!({"op":"grant","snapshot":"rows","expires_unix":expires});
        denied(request(&dir, issue(now() + 60)), "run_denied");
        let granted = control(&dir, issue(now() + 60));
        let grant = granted["grant"].as_str().unwrap();
        let result = request(&dir, run(report, Some(grant)));
        assert_eq!(result.stdout, b"Rows: 42\n");
        assert_eq!(result.stderr, b"warning\n");
        assert!(result.status.success());
        outcome("R2-count", start);
        let fresh = control(
            &dir,
            json!({"op":"refresh","snapshot":"report","script":report}),
        );
        denied(request(&dir, run(report, Some(grant))), "run_stale");
        let refreshed = fresh["script"].as_str().unwrap();
        denied(
            request(&dir, run(refreshed, Some(&"0".repeat(64)))),
            "run_denied",
        );
        let expiring = control(&dir, issue(now() + 2));
        std::thread::sleep(Duration::from_secs(2));
        denied(
            request(&dir, run(refreshed, expiring["grant"].as_str())),
            "run_denied",
        );
        for (script, code) in [
            ("printf AKIAIOSFOD; printf NN7EXAMPLE >&2", "run_withheld"),
            ("printf 'before\\0after'", "run_withheld"),
            ("printf '\\377'", "run_withheld"),
            ("echo partial; exit 2", "run_failed"),
            ("printf '%*s' 65536 x; printf x >&2", "run_limit"),
        ] {
            let handle = stage(&dir, script);
            denied(request(&dir, run(&handle, None)), code);
        }
        outcome("R4a-screening", start);
        let audit = dir.join("audit.jsonl");
        let lock = fs::File::open(&audit).unwrap();
        let delayed = stage(
            &dir,
            "for ((i=0;i<30000;i++)); do :; done; read -r n; printf 'Rows: %s\\n' \"$n\"",
        );
        lock.lock().unwrap();
        let mut pending = client(&dir, run(&delayed, Some(grant)));
        wait_for(|| active(&group) == 1);
        wait_for(|| active(&group) == 0);
        assert!(pending.try_wait().unwrap().is_none());
        std::thread::scope(|scope| {
            let revoked = scope.spawn(|| control(&dir, json!({"op":"revoke_grant","grant":grant})));
            std::thread::sleep(Duration::from_millis(120));
            lock.unlock().unwrap();
            assert_eq!(revoked.join().unwrap()["op"], "revoked");
        });
        denied(pending.wait_with_output().unwrap(), "run_denied");
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o644)).unwrap();
        denied(request(&dir, run(&literal, None)), "run_audit_failed");
        doctor(&dir, "run_audit_failed");
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o600)).unwrap();
        outcome("R4b-revocation", start);
        let busy = stage(&dir, "while :; do :; done");
        let mut jobs = (0..4)
            .map(|_| client(&dir, run(&busy, None)))
            .collect::<Vec<_>>();
        wait_for(|| active(&group) == 4);
        denied(request(&other, run(&second, None)), "run_busy");
        for process in &mut jobs {
            process.kill().unwrap();
            process.wait().unwrap();
        }
        wait_for(|| active(&group) == 0);
        assert!(request(&dir, run(&literal, None)).status.success());
        let second_lock = fs::File::open(other.join("audit.jsonl")).unwrap();
        second_lock.lock().unwrap();
        let in_flight = client(&other, run(&second, None));
        std::thread::sleep(Duration::from_millis(120));
        policy["generation"] = json!(2);
        fs::write(other.join("policy.json"), policy.to_string()).unwrap();
        second_lock.unlock().unwrap();
        denied(in_flight.wait_with_output().unwrap(), "run_denied");
        denied(request(&other, run(&second, None)), "run_denied");
        doctor(&other, "run_denied");
        let pending = client(&dir, run(&busy, None));
        wait_for(|| active(&group) == 1);
        let children =
            fs::read_to_string(format!("/proc/{0}/task/{0}/children", service.0.id())).unwrap();
        assert_eq!(children.split_whitespace().count(), 2);
        let pid = children
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<i32>()
            .unwrap();
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(pid).unwrap(),
            rustix::process::Signal::KILL,
        )
        .unwrap();
        let lost = pending.wait_with_output().unwrap();
        denied(lost, "run_cancelled");
        wait_for(|| active(&group) == 0);
        service.0.kill().unwrap();
        assert!(!service.0.wait().unwrap().success());
        outcome("R4c-service-loss", start);
        later_read(&dir);
        let log = fs::read_to_string(audit).unwrap();
        assert!(
            !log.contains("PRIVATE-ROWS-CANARY")
                && !log.contains("AKIAIOSFOD")
                && !log.contains(&literal)
        );
        for line in log.lines() {
            let obj: Value = serde_json::from_str(line).unwrap();
            assert_eq!(obj.as_object().unwrap().len(), 4);
            assert_eq!(obj["contract"], "local-runner-v1");
        }
        outcome("R4c-canary-and-read", start);
    }
}
