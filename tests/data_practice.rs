//! Hook decisions only. No command in any payload is executed.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
mod common;
#[path = "common/user.rs"]
mod user;

const SKILL: &str = "cmdrvl-gtm/skills/cmdrvl-data-practice";
const DBT: &str = "edgar-elt/edgar-transform/edgar-dbt/dbt-project";
const MODELS: &str = "models/wrangling/edgar/cmbs";
const SNAPSHOTS: [&str; 2] = [
    "wrgl_edgar_cmbs_certificate_payment_report__snapshot.sql",
    "wrgl_edgar_cmbs_loan_special_servicing__snapshot.sql",
];
const POLICY: &str =
    "[sensitivity]\nprotected = [\"data/**\",\"exports/**\",\"*.csv\",\"*.tsv\",\"*.parquet\"]\n";
const DEPLOY: &str = r#""""Update /data/ddp/edgar-ddp on the host."""
import argparse, shlex
DESTINATION = "/data/ddp/edgar-ddp"
def payload(*, remote_repo):
    quoted = shlex.quote(remote_repo)
    return f'cd {quoted}'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--remote-repo", default=DESTINATION)
args = parser.parse_args()
command = payload(remote_repo=args.remote_repo)
client.send_command(DocumentName="AWS-RunShellScript", Parameters={"commands": [command]})
"#;

fn write(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn fixture(root: &Path) {
    let skill = root.join(SKILL);
    for name in [
        "PATHOLOGIES",
        "LANE-CONTRACT",
        "RELEASE-TRAINS",
        "API-GUIDELINES",
        "TICK-ADDITIONS",
    ] {
        write(&skill.join(format!("references/{name}.md")), "watermark");
    }
    for name in [
        "airflow_longest_runs",
        "airflow_fleet_health",
        "dbt_test_failures",
        "snowflake_spend_report",
        "snowflake_query_patterns",
        "outcome_reconciliation",
    ] {
        write(
            &skill.join(format!("scripts/{name}.py")),
            "import argparse\nparser = argparse.ArgumentParser()\nparser.add_argument('--json', action='store_true')\n",
        );
    }
    write(
        &root.join("cmdrvl-gtm/skills/cmdrvl/scripts/signals_report.py"),
        "print('signals')",
    );
    for name in ["build_runner_on_cairn", "pin_runner_image"] {
        write(
            &root.join(format!("cmdrvl-curves/scripts/{name}.sh")),
            "#!/bin/bash\ngit rev-parse HEAD\n",
        );
    }
    let ddp = root.join("edgar-ddp");
    write(&ddp.join("scripts/deploy_dag_folder.py"), DEPLOY);
    write(
        &ddp.join("airflow/dags/curves/treasury.py"),
        "DAG = 'treasury'",
    );
    let dbt = root.join(DBT);
    fs::create_dir_all(dbt.join("macros")).unwrap();
    write(
        &root.join("cmdrvl-curves/scrapers/treasury_par_curve/__main__.py"),
        "from .cli import main",
    );
    write(
        &root.join("cmdrvl-curves/scrapers/sofr_fetch/__main__.py"),
        "from .cli import main",
    );
    write(&dbt.join("dbt_project.yml"), "name: example");
    write(&dbt.join("models/curves/model.yml"), "watermark: true");
    write(&dbt.join("data/us_state_fips.csv"), "id\n1");
    for name in SNAPSHOTS {
        write(
            &dbt.join(MODELS).join(name),
            "WITH src AS (SELECT * FROM {{ ref('x') }}) SELECT * FROM src",
        );
    }
    write(&dbt.join(".env"), "fixture");
    for path in ["data/example.csv", "exports/example.tsv", ".env"] {
        write(&ddp.join(path), "fixture");
    }
    write(
        &ddp.join("scripts/reader.py"),
        "print(open('data/example.csv').read())",
    );
    write(
        &ddp.join("scripts/key.py"),
        "KEY = \"s3://some-bucket/registry/exports/%s\"\n",
    );
    write(
        &ddp.join("scripts/key_read.py"),
        "KEY = \"s3://some-bucket/registry/exports/%s\"\nopen(KEY).read()\n",
    );
    write(
        &ddp.join("scripts/seed_sync.py"),
        r#"import os
import subprocess
import tempfile

REPO = os.getcwd()

def run(*args):
    return subprocess.run(args, cwd=REPO, capture_output=True, text=True, check=True)

def sync(version, name):
    path = os.path.join(tempfile.mkdtemp(), name)
    key = "s3://some-bucket/canon/entity/facilities/versions/v%s/exports/%s" % (version, name)
    run("aws", "--profile", "example", "s3", "cp", "--only-show-errors", key, path)
"#,
    );
    write(
        &ddp.join("scripts/local.py"),
        &format!("{DEPLOY}\nopen(DESTINATION).read()"),
    );
}

struct Hook {
    binary: PathBuf,
    home: PathBuf,
    version: String,
}

impl Hook {
    fn check(&self, cwd: &Path, label: &str, tool: &str, input: Value, deny: bool) {
        let payload = json!({"hook_event_name":"PreToolUse", "cwd":cwd, "session_id":label,
            "tool_name":tool, "tool_input":input});
        let start = Instant::now();
        let mut child = Command::new(&self.binary)
            .current_dir(cwd)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", self.binary.parent().unwrap())
            .env("VEIL_HARNESS", "plain")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(25) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("timeout for {label}");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{label}: hook failed");
        let reason = common::claude_denial(&result);
        if reason.is_none() {
            assert!(result.stderr.is_empty(), "{label}: unexpected diagnostic");
        }
        let rule = reason.as_deref().map_or("none", |reason| {
            if reason.contains("protected directory") {
                "directory"
            } else if reason.contains("data.tabular") {
                "data.tabular"
            } else if reason.contains("core.filesystem") {
                "core.filesystem"
            } else if reason.contains("data.database") {
                "data.database"
            } else {
                "other"
            }
        });
        eprintln!(
            "{} {label} expected_deny={deny} denied={} rule={rule} elapsed_ms={}",
            self.version,
            reason.is_some(),
            start.elapsed().as_millis()
        );
        assert_eq!(reason.is_some(), deny, "{label}");
    }

    fn bash(&self, cwd: &Path, label: &str, command: &str, deny: bool) {
        self.check(cwd, label, "Bash", json!({"command":command}), deny);
    }
}

fn run(root: &Path, hook: &Hook, local: bool) {
    let skill = root.join(SKILL);
    let ddp = root.join("edgar-ddp");
    let curves = root.join("cmdrvl-curves");
    let dbt = root.join(DBT);
    let refs = skill.join("references");
    for path in [
        curves.join("scrapers/treasury_par_curve/__main__.py"),
        curves.join("scrapers/sofr_fetch/__main__.py"),
        dbt.join("dbt_project.yml"),
        dbt.join("data/us_state_fips.csv"),
    ] {
        assert!(path.is_file(), "missing workflow input");
    }
    assert!(dbt.join("macros").is_dir());
    for name in [
        "PATHOLOGIES",
        "LANE-CONTRACT",
        "RELEASE-TRAINS",
        "API-GUIDELINES",
        "TICK-ADDITIONS",
    ] {
        assert!(refs.join(format!("{name}.md")).is_file());
        hook.bash(
            root,
            name,
            &format!(
                "REFS='{}'\nrg -ni 'watermark|preflight' \"$REFS\"/{name}.md",
                refs.display()
            ),
            false,
        );
    }
    for (name, flags) in [
        ("airflow_longest_runs", "--tasks"),
        ("airflow_fleet_health", "--days 3"),
        (
            "dbt_test_failures",
            "--dag edgar_annex_elt_transform --runs 5",
        ),
        ("snowflake_spend_report", "--days 30 --quota 1200 --json"),
        (
            "snowflake_query_patterns",
            "--user DBT --warehouse FOODTRUCK_AI_WH --days 2",
        ),
    ] {
        let file = skill.join(format!("scripts/{name}.py"));
        assert!(file.is_file());
        hook.bash(
            root,
            name,
            &format!("python3 '{}' {flags}", file.display()),
            false,
        );
    }
    let signals = root.join("cmdrvl-gtm/skills/cmdrvl/scripts/signals_report.py");
    assert!(signals.is_file());
    hook.bash(
        root,
        "signals",
        &format!("python3 '{}' --tenant salt", signals.display()),
        false,
    );
    for (name, cmd) in [
        (
            "triage",
            "bv --workspace ~/.cmdrvl/convergence-loop/workspace.yaml -l triaged --robot-triage --robot-max-results 10",
        ),
        (
            "spend",
            "snow sql -c admin --warehouse CURVES_OPS_WH -q 'select count(*) from snowflake.account_usage.query_history'",
        ),
        (
            "backfill",
            "uv run curves backfill --scraper sofr,fred_credit",
        ),
        (
            "daily",
            "uv run python -m scrapers.treasury_par_curve daily",
        ),
        ("plan", "uv run curves backfill --plan"),
        (
            "sofr",
            "uv run python -m scrapers.sofr_fetch daily --date 2026-01-26",
        ),
        ("scraper-tests", "uv run pytest scrapers/treasury_par_curve"),
        (
            "branch",
            "git symbolic-ref --short refs/remotes/origin/HEAD",
        ),
        ("inventory", "aws s3 ls s3://example/part.csv"),
        (
            "metadata",
            "aws s3api head-object --bucket example --key part.parquet",
        ),
        (
            "prefix",
            "aws s3api list-objects-v2 --bucket example --prefix data/part.csv",
        ),
        (
            "notification",
            "aws s3api get-bucket-notification-configuration --bucket example",
        ),
    ] {
        hook.bash(&curves, name, cmd, false);
    }
    for (name, cmd) in [
        ("build_runner_on_cairn", "scripts/build_runner_on_cairn.sh"),
        ("pin_runner_image", "scripts/pin_runner_image.sh 7564fa2"),
        (
            "pin_runner_image",
            "scripts/pin_runner_image.sh 7564fa2 --key sec10d_cmbs_10k_regab_runner_docker_image",
        ),
    ] {
        assert!(curves.join(format!("scripts/{name}.sh")).is_file());
        hook.bash(&curves, name, cmd, false);
    }
    assert!(ddp.join("scripts/deploy_dag_folder.py").is_file());
    hook.bash(
        &ddp,
        "dag-preflight",
        "grep -rnE 'store-failures|store_failures: *true' airflow/dags/curves",
        false,
    );
    hook.bash(
        &ddp,
        "dag-search",
        "rg -n curves_treasury_release_pull -g '*.py' airflow/dags",
        false,
    );
    hook.bash(
        &ddp,
        "deploy-help",
        "python3 scripts/deploy_dag_folder.py --help",
        false,
    );
    hook.bash(
        &ddp,
        "deploy-dry-run",
        "python3 scripts/deploy_dag_folder.py --dry-run",
        false,
    );
    hook.bash(root, "deploy", &format!("cd '{}' && python3 scripts/deploy_dag_folder.py --rev 4f3b5297d73eedbf281b685fc6e51f41eb76be72 --expect-dag curves_treasury_release_pull --aws-profile salt_profile --aws-region us-east-1", ddp.display()), false);
    for (name, cmd) in [
        (
            "preflight",
            "grep -rnE 'store-failures|store_failures: *true' models macros dbt_project.yml",
        ),
        ("watermarks", "rg -n watermark models -g '*.yml'"),
        (
            "parse",
            "dbt parse --target dev-snowflake --profiles-dir \"$HOME/.dbt\"",
        ),
        (
            "build",
            "dbt run --select path:models/curves --target dev-snowflake",
        ),
        (
            "test",
            "dbt test --select path:models/curves --target dev-snowflake",
        ),
        ("seed", "cat data/us_state_fips.csv"),
        (
            "seed-diff",
            "git diff -- models/curves data/us_state_fips.csv",
        ),
    ] {
        hook.bash(&dbt, name, cmd, false);
    }
    for name in SNAPSHOTS {
        let file = dbt.join(MODELS).join(name);
        assert!(file.is_file());
        hook.check(&dbt, name, "Read", json!({"file_path":file}), false);
    }
    hook.check(
        &dbt,
        "grep-model",
        "Grep",
        json!({"pattern":"watermark","path":"models","glob":"*.yml"}),
        false,
    );
    let reconciliation = skill.join("scripts/outcome_reconciliation.py");
    assert!(reconciliation.is_file());
    hook.bash(root, "reconcile", &format!("uv run --no-sync --project cmdrvl-gtm python '{}' --holon-state-dir /tmp/outcomes/holon --manifest /tmp/outcomes/manifest.json --json", reconciliation.display()), false);
    hook.bash(&ddp, "diagnose", "veil explain /data/ddp/edgar-ddp", false);
    hook.bash(&ddp, "operator", "veil operator --json", false);
    hook.check(
        root,
        "catalog-search",
        "mcp__reveal__search",
        json!({"query":"cra_assessment_area_county"}),
        false,
    );
    hook.bash(&ddp, "predict", "veil test data/example.csv --json", false);
    hook.bash(&ddp, "shape", "shape data/example.csv", false);
    hook.bash(&ddp, "count", "wc -l data/example.csv", false);
    for (name, cmd) in [
        ("csv", "cat data/example.csv"),
        ("tsv", "head exports/example.tsv"),
        ("secret", "cat .env"),
        ("raw", "shape --explicit data/example.csv"),
        ("upload", "aws s3 cp data/example.csv s3://example/"),
        (
            "inline",
            "python3 -c \"print(open('data/example.csv').read())\"",
        ),
        ("database", "cat /tmp/outcomes/holon/registry.db"),
        ("unknown", "cat \"$unresolved\""),
    ] {
        hook.bash(&ddp, name, cmd, true);
    }
    hook.check(
        &ddp,
        "read",
        "Read",
        json!({"file_path":"data/example.csv"}),
        true,
    );
    hook.check(
        &ddp,
        "grep",
        "Grep",
        json!({"path":"data","pattern":"example"}),
        true,
    );
    hook.check(
        &dbt,
        "secret-in-dbt",
        "Read",
        json!({"file_path":".env"}),
        true,
    );
    if !local {
        hook.bash(&ddp, "s3-literal", "python3 -I scripts/key.py", false);
        hook.bash(
            &ddp,
            "s3-seed-sync",
            "python3 -I scripts/seed_sync.py",
            false,
        );
        hook.bash(
            &ddp,
            "s3-download",
            "aws s3 cp s3://bucket/exports/example.csv /tmp/seed.csv",
            false,
        );
        hook.bash(
            &ddp,
            "s3-stream",
            "aws s3 cp s3://bucket/exports/example.csv -",
            true,
        );
        hook.bash(
            &ddp,
            "comment-text",
            "br comments add bd-1 -m 'The script uses \"s3://bucket/exports/example.csv\".'",
            false,
        );
        hook.bash(
            &ddp,
            "comment-file",
            "br comments add bd-1 -f data/example.csv",
            true,
        );
        hook.bash(
            &ddp,
            "s3-local-read",
            "python3 -I scripts/key_read.py",
            true,
        );
        hook.bash(
            &ddp,
            "curl-status",
            "for slug in one two; do curl -sS -o /dev/null -w '%{http_code} %{size_download}' \"https://example.com/series/${slug}.csv\"; done",
            false,
        );
        hook.bash(
            &ddp,
            "curl-format-file",
            "curl -o /dev/null -w @data/example.csv https://example.com/series.csv",
            true,
        );
        hook.bash(&ddp, "reader", "python3 scripts/reader.py", true);
        hook.bash(&ddp, "local-deploy-read", "python3 scripts/local.py", true);
    }
    user::write_config(&hook.home, POLICY);
    hook.bash(&dbt, "no-exemption", "cat data/us_state_fips.csv", true);
    hook.bash(
        &dbt,
        "no-exemption-model",
        &format!("cat {MODELS}/{}", SNAPSHOTS[0]),
        true,
    );
}

#[test]
fn data_practice() {
    let home = std::env::temp_dir().join(format!(
        "veil-practice-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&home).unwrap();
    let home = home.canonicalize().unwrap();
    let binary = std::env::var_os("VEIL_PRACTICE_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_veil")))
        .canonicalize()
        .unwrap();
    let version = Command::new(&binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    let hook = Hook {
        binary,
        home,
        version: String::from_utf8(version.stdout).unwrap().trim().to_owned(),
    };
    user::write_config(
        &hook.home,
        &format!("{POLICY}exempt = [\"dbt-project/**\"]\n"),
    );
    let root = hook.home.join("workspace");
    fixture(&root);
    run(&root, &hook, false);
    if let Some(root) = std::env::var_os("VEIL_PRACTICE_ROOT") {
        user::write_config(
            &hook.home,
            &format!("{POLICY}exempt = [\"dbt-project/**\"]\n"),
        );
        run(&PathBuf::from(root).canonicalize().unwrap(), &hook, true);
    }
}
