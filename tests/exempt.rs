//! bd-30b.13: `[sensitivity] exempt` in the user's settings takes a folder of
//! ordinary data back out of a pattern as wide as `data/**`. The real binary.
//! That a project file cannot set it is in tests/project_floor.rs.

#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

mod common;
#[path = "common/user.rs"]
mod user;

const PROTECTED: &str = "[sensitivity]\nprotected = [\"data/**\", \"*.csv\"]\n";
const EXEMPT: &str = "exempt = [\"shop/dbt/**\"]\n";

struct Repo {
    root: PathBuf,
}

impl Repo {
    fn new() -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "veil-exempt-{}-{nanos}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        for file in [
            "shop/dbt/data/seed.csv",
            "shop/dbt/data/notes.yml",
            "shop/dbt/.env",
            "shop/other/data/seed.csv",
            "data/clients.csv",
            ".cmdrvl/secrets/data/key.csv",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().expect("a file has a directory")).expect("directory");
            fs::write(path, "id,name\n1,x\n").expect("file");
        }
        let root = fs::canonicalize(root).expect("root should canonicalize");
        symlink(
            root.join("data/clients.csv"),
            root.join("shop/dbt/data/link.csv"),
        )
        .expect("link out of the exempt folder");
        symlink(root.join("shop/dbt/data"), root.join("seeds")).expect("link into it");
        user::write_config(&root, &format!("{PROTECTED}{EXEMPT}"));
        Self { root }
    }

    fn veil(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_veil"))
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("veil should spawn");
        // a command that reads no input may be gone before it is written
        let _ = child
            .stdin
            .take()
            .expect("stdin should be piped")
            .write_all(stdin.as_bytes());
        child.wait_with_output().expect("veil should exit")
    }

    fn denial(&self, tool: &str, input: &Value) -> Option<String> {
        let payload = json!({
            "session_id": "exempt",
            "cwd": self.root,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        });
        common::claude_denial(&self.veil(&[], &payload.to_string()))
    }

    fn wrong(&self, denied: bool, calls: &[(&str, Value)]) -> Vec<String> {
        calls
            .iter()
            .map(|(tool, input)| (tool, input, self.denial(tool, input)))
            .filter(|(_, _, denial)| denial.is_some() != denied)
            .map(|(tool, input, denial)| format!("{tool} {input}: {denial:?}"))
            .collect()
    }
}

fn bash(command: &str) -> (&'static str, Value) {
    ("Bash", json!({ "command": command }))
}

fn read(path: &str) -> (&'static str, Value) {
    ("Read", json!({ "file_path": path }))
}

#[test]
fn snapshot_models_require_an_exempt_dbt_tree_and_source_evidence() {
    let repo = Repo::new();
    let root = repo.root.join("dbt-project");
    let models = root.join("models/staging");
    fs::create_dir_all(&models).unwrap();
    fs::create_dir_all(root.join("macros")).unwrap();
    fs::write(root.join("dbt_project.yml"), "name: example\n").unwrap();
    let model = "WITH src AS (SELECT * FROM {{ ref('events') }}) SELECT * FROM src\n";
    let path = "dbt-project/models/staging/events__snapshot.sql";
    fs::write(repo.root.join(path), model).unwrap();
    fs::write(models.join("loans__snapshot.sql"), model).unwrap();
    let calls = [
        read(path),
        read("dbt-project/models/staging/loans__snapshot.sql"),
        bash(&format!("git diff -- {path}")),
        bash("rg watermark dbt-project/models"),
        bash(
            "cd dbt-project && grep -rnE 'store-failures|store_failures: *true' models macros dbt_project.yml",
        ),
    ];
    let wrong = repo.wrong(true, &calls);
    assert!(wrong.is_empty(), "{wrong:?}");
    user::write_config(
        &repo.root,
        &format!("{PROTECTED}exempt = [\"dbt-project/**\"]\n"),
    );
    let wrong = repo.wrong(false, &calls);
    assert!(wrong.is_empty(), "{wrong:?}");
    let result = repo.veil(&["explain", path, "--json"], "");
    let doc: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(doc["decision"]["action"], "allow");
    assert!(doc["match"]["pack"].is_null());
    for file in [
        "customer_snapshot.sql",
        "backup__snapshot.sql",
        "data.db",
        "old.sql.gz",
        ".env",
    ] {
        fs::write(models.join(file), model).unwrap();
        assert!(
            repo.denial(
                "Read",
                &read(&format!("dbt-project/models/staging/{file}")).1
            )
            .is_some(),
            "{file}"
        );
    }
    fs::write(
        models.join("dumped__snapshot.sql"),
        format!("{model}INSERT INTO t VALUES (1);"),
    )
    .unwrap();
    fs::write(
        models.join("plain__snapshot.sql"),
        "SELECT * FROM customers",
    )
    .unwrap();
    fs::write(
        models.join("comment__snapshot.sql"),
        "SELECT * FROM customers -- FROM {{ ref('x') }}",
    )
    .unwrap();
    fs::hard_link(repo.root.join(path), models.join("alias__snapshot.sql")).unwrap();
    symlink(
        repo.root.join("data/clients.csv"),
        models.join("linked__snapshot.sql"),
    )
    .unwrap();
    let wrong = repo.wrong(
        true,
        &[
            read("dbt-project/models/staging/dumped__snapshot.sql"),
            read("dbt-project/models/staging/plain__snapshot.sql"),
            read("dbt-project/models/staging/comment__snapshot.sql"),
            read("dbt-project/models/staging/alias__snapshot.sql"),
            read("dbt-project/models/staging/linked__snapshot.sql"),
            bash("rg watermark dbt-project/models"),
        ],
    );
    assert!(wrong.is_empty(), "{wrong:?}");
    user::write_config(
        &repo.root,
        "[sensitivity]\nprotected = [\"dbt-project/models/**\"]\nexempt = [\"dbt-project/**\"]\n",
    );
    assert!(
        repo.denial(
            "Read",
            &read("dbt-project/models/staging/loans__snapshot.sql").1
        )
        .is_some()
    );
}

#[test]
fn an_exempt_folder_is_worked_on_like_any_other() {
    let repo = Repo::new();
    let calls = [
        read("shop/dbt/data/seed.csv"),
        read("shop/dbt/data/notes.yml"),
        read("seeds/seed.csv"),
        bash("cat shop/dbt/data/seed.csv"),
        bash("cat shop/dbt/data/seed.csv | head -3"),
        bash("cat < shop/dbt/data/seed.csv"),
        bash("cd shop/dbt && awk -F, '{print $2}' data/seed.csv"),
        bash("git diff -- shop/dbt/data/seed.csv"),
        bash("cp shop/dbt/data/seed.csv /tmp/x.txt"),
        bash("aws s3 cp shop/dbt/data/seed.csv s3://b/k"),
        bash("python3 -c \"print(open('shop/dbt/data/seed.csv').read())\""),
        bash("wc -l shop/dbt/data/seed.csv && sort shop/dbt/data/new.csv"),
        bash("rg x shop/dbt/data/notes.yml shop/dbt/data/seed.csv"),
    ];
    let wrong = repo.wrong(false, &calls);
    assert!(wrong.is_empty(), "should be allowed: {wrong:#?}");

    // the control: without the exemption each of them is refused
    user::write_config(&repo.root, PROTECTED);
    let wrong = repo.wrong(true, &calls);
    assert!(wrong.is_empty(), "should be denied: {wrong:#?}");
}

/// A relative pattern names the folder in every checkout, wherever the session
/// started, and not a folder that only shares its last name.
#[test]
fn a_relative_exemption_holds_in_every_checkout() {
    let repo = Repo::new();
    let deep = repo.root.join("work/group/shop/dbt/seeds/data/seed.csv");
    let other = repo.root.join("work/client/dbt/seeds/data/seed.csv");
    for file in [&deep, &other] {
        fs::create_dir_all(file.parent().expect("a file has a directory")).expect("directory");
        fs::write(file, "id,name\n1,x\n").expect("file");
    }
    let (deep, other) = (deep.display(), other.display());

    let wrong = repo.wrong(
        false,
        &[
            read(&deep.to_string()),
            bash(&format!("cat {deep}")),
            bash("cat work/group/shop/dbt/seeds/data/seed.csv"),
            bash("cd work/group/shop/dbt/seeds && cat data/seed.csv"),
            bash("cd work/group/shop && git status && cat dbt/seeds/data/seed.csv"),
        ],
    );
    assert!(wrong.is_empty(), "should be allowed: {wrong:#?}");

    let wrong = repo.wrong(
        true,
        &[
            read(&other.to_string()),
            bash(&format!("cat {other}")),
            bash("cd work/client/dbt && cat seeds/data/seed.csv"),
        ],
    );
    assert!(wrong.is_empty(), "should be denied: {wrong:#?}");
}

#[test]
fn an_exemption_reaches_nothing_else() {
    let repo = Repo::new();
    let wrong = repo.wrong(
        true,
        &[
            read("data/clients.csv"),
            read("shop/other/data/seed.csv"),
            bash("cat shop/other/data/seed.csv"),
            bash("cat shop/dbt/data/seed.csv data/clients.csv"),
            bash("python3 -c \"open('shop/dbt/data/seed.csv'); open('data/clients.csv')\""),
            bash("duckdb -c \"from 'shop/dbt/data/seed.csv' join 'shop/other/data/seed.csv'\""),
            bash(&format!(
                "cd shop/dbt && duckdb -c \"select {} from '{}/data/clients.csv'\"",
                "'a', ".repeat(40),
                repo.root.display()
            )),
            bash("cat shop/dbt/../other/data/seed.csv"),
            bash("cat shop/dbt/../../data/not-there.csv"),
            // the search reaches the folder that is not exempt
            bash("rg x ."),
            bash("grep -r x shop"),
            (
                "Grep",
                json!({ "pattern": "x", "path": "shop", "output_mode": "content" }),
            ),
            // a link is judged by where it leads
            read("shop/dbt/data/link.csv"),
            bash("cat shop/dbt/data/link.csv"),
            bash("grep -r x shop/dbt/data"),
            // what a built-in pack protects
            read("shop/dbt/.env"),
            bash("cat shop/dbt/.env"),
        ],
    );
    assert!(wrong.is_empty(), "should be denied: {wrong:#?}");
}

#[test]
fn no_exemption_opens_the_built_in_profile() {
    let repo = Repo::new();
    user::write_config(
        &repo.root,
        &format!("{PROTECTED}exempt = [\"/**\", \".cmdrvl/**\", \"*.csv\", \"*.toml\"]\n"),
    );
    let wrong = repo.wrong(
        true,
        &[
            read(".cmdrvl/secrets/data/key.csv"),
            bash("cat .cmdrvl/secrets/data/key.csv"),
            bash("cat .cmdrvl/config/veil/config.toml"),
        ],
    );
    assert!(wrong.is_empty(), "should be denied: {wrong:#?}");
    let wrong = repo.wrong(false, &[read("data/clients.csv")]);
    assert!(wrong.is_empty(), "should be allowed: {wrong:#?}");
}

#[test]
fn config_and_explain_show_the_exemption() {
    let repo = Repo::new();
    let json = |args: &[&str]| -> Value {
        serde_json::from_slice(&repo.veil(args, "").stdout).expect("JSON on stdout")
    };

    assert_eq!(
        json(&["config", "--json"])["sensitivity"]["exempt"],
        json!(["shop/dbt/**"])
    );
    let explained = json(&["explain", "shop/dbt/data/seed.csv", "--json"]);
    assert_eq!(explained["match"]["exempt_pattern"], "shop/dbt/**");
    assert_eq!(explained["match"]["protected_pattern"], Value::Null);
    assert_eq!(explained["decision"]["action"], "allow");
}
