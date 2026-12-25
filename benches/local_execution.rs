//! Compare the ordinary public projection against the hook projection using
//! fresh processes. Each process reads a real script and evaluates policy.
use std::{env, fs, path::Path, process::Command, time::Instant};

fn trial(path: &Path, variant: &str) {
    let input = veil::hook::parse_hook_input(
        &serde_json::json!({
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "cwd": path, "tool_input": {"command":"bash build.sh"}
        })
        .to_string(),
    )
    .expect("hook payload");
    let config = veil::config::load_config_in_home(path, path)
        .expect("fixture policy")
        .0;
    let packs = veil::packs::PackRegistry::with_built_ins();
    let start = Instant::now();
    let (probes, opaque, read, denied) =
        veil::benchmark_hook_projection(&input, &config, &packs, variant == "hook");
    println!(
        "{} {probes} {opaque} {read} {denied}",
        start.elapsed().as_nanos()
    );
}

fn measure(path: &Path, variant: &str) -> (u128, u64, usize, bool, bool, bool) {
    let mut time = Command::new("/usr/bin/time");
    if cfg!(target_os = "macos") {
        time.arg("-l");
    } else {
        time.args(["-f", "%M"]);
    }
    let output = time
        .arg(env::current_exe().unwrap())
        .arg("trial")
        .arg(path)
        .arg(variant)
        .output()
        .unwrap();
    let stats = std::str::from_utf8(&output.stderr).unwrap();
    assert!(output.status.success(), "{stats}");
    let rss = if cfg!(target_os = "macos") {
        stats
            .lines()
            .find(|line| line.contains("maximum resident set size"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    } else {
        stats.trim().parse::<u64>().unwrap() * 1024
    };
    let mut fields = std::str::from_utf8(&output.stdout)
        .unwrap()
        .split_whitespace();
    let ns = fields.next().unwrap().parse().unwrap();
    let probes = fields.next().unwrap().parse().unwrap();
    let opaque = fields.next().unwrap().parse().unwrap();
    let read = fields.next().unwrap().parse().unwrap();
    let denied = fields.next().unwrap().parse().unwrap();
    (ns, rss, probes, opaque, read, denied)
}

#[cfg(all(feature = "local-runner", target_os = "linux", target_arch = "x86_64"))]
mod runner {
    use rustix::fs::inotify;
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;
    use std::{
        env, fs,
        mem::MaybeUninit,
        path::Path,
        time::{Duration, Instant},
    };
    use veil::runner::{
        Error,
        linux::image_digest,
        service::{Benchmark, Times},
    };

    const TRIALS: usize = 200;
    const WARMUPS: usize = 20;

    fn percentiles(rows: &[Times], field: fn(&Times) -> Duration) -> (u128, u128) {
        let mut durations = rows
            .iter()
            .map(|row| field(row).as_nanos())
            .collect::<Vec<_>>();
        durations.sort_unstable();
        (durations[TRIALS / 2 - 1], durations[TRIALS * 95 / 100 - 1])
    }

    fn report(name: &str, variant: &str, rows: &[Times], opens: usize) -> (u128, u128) {
        let mut values = Vec::new();
        for (phase, measure) in [
            (
                "staging",
                (|row: &Times| row.staging) as fn(&Times) -> Duration,
            ),
            ("authorization", |row| row.authorization),
            ("admission", |row| row.staging + row.authorization),
            ("spawn", |row| row.spawn),
            ("execution_capture", |row| row.capture),
            ("scan", |row| row.scan),
            ("audit", |row| row.audit),
            ("receive", |row| row.receive),
            ("total", |row| row.total),
        ] {
            let (p50, p95) = percentiles(rows, measure);
            values.push(format!("{phase}={p50}/{p95}"));
        }
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let peak = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        println!(
            "runner {name} {variant} trials={TRIALS} opens={opens} host_peak_rss_kib={peak} p50/p95_ns {}",
            values.join(" ")
        );
        (
            percentiles(rows, |r| r.staging + r.authorization).1,
            percentiles(rows, |r| r.total).1,
        )
    }

    fn fixture(
        directory: &Path,
        image: &Path,
        group: &Path,
    ) -> Vec<(String, usize, Option<usize>)> {
        fs::create_dir(directory).unwrap();
        let inventory = directory.join("inventory");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&inventory)
            .unwrap();
        let rows = "PRIVATE-ROWS-CANARY\n".repeat(42);
        fs::write(inventory.join("rows"), &rows).unwrap();
        let mut scripts = serde_json::Map::new();
        let mut cases = Vec::new();
        for size in [4096, 262144] {
            for output in [Some(0), Some(4096), Some(65536), None] {
                let name = format!(
                    "{size}-{}",
                    output.map_or_else(|| "denied".into(), |n| n.to_string())
                );
                let command = match output {
                    Some(0) => ":".to_owned(),
                    Some(n) => format!("printf '%*s' {n} \"Rows: $n\""),
                    None => "printf AKIAIOSFOD; printf NN7EXAMPLE >&2".to_owned(),
                };
                let mut script = format!(
                    "{}read -r n; [[ $n == 42 ]] || exit 1\n{command}\n#",
                    ":\n".repeat(300)
                );
                script.push_str(&"p".repeat(size - script.len()));
                fs::write(inventory.join(&name), &script).unwrap();
                scripts.insert(name.clone(), json!({"path":name,"digest":blake3::hash(script.as_bytes()).to_hex().to_string()}));
                cases.push((name, size, output));
            }
        }
        let policy = json!({
            "project":"bench","generation":1,"operator":1,"recipient":65534,
            "image":image,"cgroup":group,"directory":directory,"inventory":inventory,
            "runtime":blake3::Hash::from_bytes(image_digest(image).unwrap()).to_hex().to_string(),
            "bwrap":blake3::hash(&fs::read("/usr/bin/bwrap").unwrap()).to_hex().to_string(),
            "scripts":scripts,"facts":{"rows":{"path":"rows","digest":blake3::hash(rows.as_bytes()).to_hex().to_string()}}
        });
        fs::write(directory.join("policy.json"), policy.to_string()).unwrap();
        cases
    }

    pub fn operator(path: &Path) {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(veil::runner::session::MAX_FRAME as u64 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        let request = veil::runner::session::decode(&bytes).unwrap();
        let response = veil::runner::operator_request(path, &request).unwrap();
        println!("{}", serde_json::to_string(&response).unwrap());
    }

    pub fn run() {
        let directory = std::path::PathBuf::from(format!("/run/veil-bench-{}", std::process::id()));
        let image = env::var("VEIL_TEST_IMAGE").unwrap();
        let group = env::var("VEIL_TEST_CGROUP").unwrap();
        let cases = fixture(&directory, Path::new(&image), Path::new(&group));
        let started = Instant::now();
        let mut host = Benchmark::open(&directory.join("policy.json")).unwrap();
        let startup = started.elapsed();
        let started = Instant::now();
        host.grant().unwrap();
        println!(
            "runner startup_ns={} grant_ns={} warmups={WARMUPS} trials_per_variant={TRIALS}",
            startup.as_nanos(),
            started.elapsed().as_nanos()
        );
        let mut gates = true;
        for (name, size, expected) in cases {
            let handle = host.load(&name).unwrap();
            let watcher =
                inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)
                    .unwrap();
            inotify::add_watch(
                &watcher,
                directory.join("inventory").join(&name),
                inotify::WatchFlags::OPEN,
            )
            .unwrap();
            inotify::add_watch(
                &watcher,
                directory.join("inventory/rows"),
                inotify::WatchFlags::OPEN,
            )
            .unwrap();
            let mut buf = [MaybeUninit::uninit(); 1024];
            let mut events = inotify::Reader::new(&watcher, &mut buf);
            let mut rows = [Vec::new(), Vec::new()];
            let mut opens = [0usize; 2];
            for trial in 0..WARMUPS + TRIALS {
                for index in [trial % 2, 1 - trial % 2] {
                    let pin = (index == 1).then_some(handle.as_str());
                    let result = host
                        .trial(&name, pin, expected.ok_or(Error::Withheld))
                        .unwrap();
                    let mut count = 0;
                    loop {
                        match events.next() {
                            Ok(item) => {
                                assert!(item.events().contains(inotify::ReadFlags::OPEN));
                                count += 1;
                            }
                            Err(rustix::io::Errno::AGAIN) => break,
                            Err(error) => panic!("source watch failed {error}"),
                        }
                    }
                    assert_eq!(count, 1 - index);
                    if trial >= WARMUPS {
                        rows[index].push(result);
                        opens[index] += count;
                    }
                }
            }
            let cold = report(&name, "cold", &rows[0], opens[0]);
            let replay = report(&name, "replay", &rows[1], opens[1]);
            let passed = replay.1 * 100 <= cold.1 * 110
                && if size == 4096 {
                    replay.0 <= 1_000_000
                } else {
                    replay.0 * 100 <= cold.0 * 80
                };
            host.revoke(&handle).unwrap();
            host.trial(&name, Some(&handle), Err(Error::Stale)).unwrap();
            println!(
                "runner {name} gate={passed} useful={} withheld={} revoked_handle_checks=1",
                if expected.is_some() { 2 * TRIALS } else { 0 },
                if expected.is_none() { 2 * TRIALS } else { 0 }
            );
            gates &= passed;
        }
        assert!(gates, "replay did not meet the declared latency contract");
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    #[cfg(all(feature = "local-runner", target_os = "linux", target_arch = "x86_64"))]
    match args.as_slice() {
        [_, child] if child == "intake" => {
            let _ = veil::runner::supervisor::intake();
            return;
        }
        [_, child, path] if child == "bench-operator" => {
            runner::operator(Path::new(path));
            return;
        }
        [_, child, ..] if child == "runner" => {
            runner::run();
            return;
        }
        _ => {}
    }
    if let [_, child, path, variant] = args.as_slice()
        && child == "trial"
    {
        trial(Path::new(path), variant);
        return;
    }
    assert_eq!(args.get(1).map(String::as_str), Some("hook"));
    let root = env::temp_dir().join(format!("veil-hook-bench-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    fs::write(
        root.join(".veil.toml"),
        "[sensitivity]\nprotected = [\"private.csv\"]\n",
    )
    .unwrap();
    for n in [64, 70, 300, 1024] {
        for kind in ["plain", "assigned", "nested", "half", "over"] {
            let assigned = match kind {
                "assigned" => 8,
                "half" => n / 2,
                _ => 0,
            };
            let mut text = String::new();
            for i in 0..assigned {
                text.push_str(&format!("x{i}=work{i}\n"));
            }
            let body = if kind == "nested" {
                "bash -c 'echo ok'\n"
            } else {
                "echo ok\n"
            };
            text.push_str(&body.repeat(n - assigned));
            if kind == "over" {
                text.push_str(&"echo ok\n".repeat(1025 - n));
            }
            fs::write(root.join("build.sh"), &text).expect("fixture");
            let mut rows = [Vec::new(), Vec::new()];
            for round in 0..220 {
                for offset in 0..2 {
                    let index = (offset + round) % 2;
                    let variant = ["public", "hook"][index];
                    let sample = measure(&root, variant);
                    assert!(!sample.4);
                    if kind == "plain" || kind == "assigned" {
                        assert!(!sample.3 && !sample.5);
                    }
                    if round >= 20 {
                        rows[index].push(sample);
                    }
                }
            }
            for (i, values) in rows.iter_mut().enumerate() {
                values.sort_unstable();
                let refusals = values.iter().filter(|row| row.5).count();
                let peak = values.iter().map(|row| row.1).max().unwrap();
                println!(
                    "hook {kind} {n} assignments={assigned} variant={} trials=200 p50_ns={} p95_ns={} peak_rss_bytes={peak} probes={} refused={refusals}",
                    ["public", "hook"][i],
                    values[99].0,
                    values[189].0,
                    values[0].2
                );
            }
            if kind == "plain" || kind == "assigned" {
                text.truncate(text.len() - body.len());
                text.push_str("cat private.csv\n");
                fs::write(root.join("build.sh"), text).unwrap();
                for variant in ["public", "hook"] {
                    let check = measure(&root, variant);
                    assert!(check.4 && check.5 && !check.3, "missed a protected read");
                }
            }
        }
    }
}
