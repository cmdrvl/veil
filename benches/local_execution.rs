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

fn main() {
    let args: Vec<_> = env::args().collect();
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
