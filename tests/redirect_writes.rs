//! bd-30b.5: veil keeps protected data out of the agent's context, and a
//! redirection that writes a file puts nothing there. So where a command writes
//! is not judged, a protected file and a target veil cannot resolve included.
//! That replaces bd-qe9 and bd-bow, which refused both.
//!
//! What stays judged is what the same line reads, and a write to what decides
//! veil's own answers (`tests/config_guard.rs`, `tests/derived.rs`). `<>` opens
//! a file for reading too, so it is a read (`tests/redirections.rs`).
//!
//! Every case drives the real binary with a `PreToolUse` payload.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

mod common;
#[path = "common/user.rs"]
mod user;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "veil-redirect-writes-{}-{time}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["home/.cmdrvl/secrets", "project/data", "project/scripts"] {
            fs::create_dir_all(root.join(directory)).expect("fixture directory");
        }
        let fixture = Self {
            root: fs::canonicalize(root).expect("canonical fixture root"),
        };
        for (file, content) in [
            (".veil.toml", "[sensitivity]\nprotected = [\"data/**\"]\n"),
            ("data/ledger.csv", "loan_id,balance\n1,100\n"),
            ("notes.md", "notes\n"),
            ("notes.json", "{}\n"),
            ("scripts/append.sh", "echo x >>data/ledger.csv\n"),
            ("scripts/to-variable.sh", "echo x >\"$OUT\"\n"),
        ] {
            fs::write(fixture.project().join(file), content).expect("fixture file");
        }
        fs::write(fixture.home().join(".cmdrvl/secrets/k"), "placeholder\n").expect("secret");
        symlink("data/ledger.csv", fixture.project().join("ledger-link")).expect("file link");
        symlink(
            fixture.home().join(".cmdrvl/config/veil/config.toml"),
            fixture.project().join("settings-later"),
        )
        .expect("dangling link");
        fixture
    }

    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// The reason the hook gives for refusing `command`, or `None`. `OUT` and
    /// `D` name a protected file and its directory in the hook's environment.
    fn refusal(&self, command: &str) -> Option<String> {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "session_id": "s1",
            "cwd": self.project(),
            "tool_name": "Bash",
            "tool_input": {"command": command},
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_veil"))
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", "/usr/bin:/bin")
            .env("OUT", "data/ledger.csv")
            .env("D", "data")
            .current_dir(self.project())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("veil hook");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("payload");
        common::claude_denial(&child.wait_with_output().expect("hook exit"))
    }

    fn audit(&self) -> Vec<Value> {
        fs::read_to_string(self.home().join(".cmdrvl/logs/veil/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit JSON"))
            .collect()
    }

    /// Every one of `commands` is allowed. All are tried, so one run lists
    /// every failure.
    #[track_caller]
    fn assert_allowed(&self, commands: &[&str]) {
        let refused: Vec<String> = commands
            .iter()
            .filter_map(|command| {
                self.refusal(command)
                    .map(|reason| format!("{command:?}: {reason}"))
            })
            .collect();
        assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
    }

    /// Every one of `commands` is refused for a reason that holds `because`.
    #[track_caller]
    fn assert_refused(&self, commands: &[&str], because: &str) {
        let wrong: Vec<String> = commands
            .iter()
            .filter_map(|command| match self.refusal(command) {
                Some(reason) if reason.contains(because) => None,
                other => Some(format!("{command:?}: {other:?}")),
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "not refused for {because:?}:\n{}",
            wrong.join("\n")
        );
    }
}

#[test]
fn writing_over_a_protected_file_is_allowed_and_not_recorded() {
    let fixture = Fixture::new();
    fixture.assert_allowed(&[
        // the operators, spaced and attached
        "echo x >> data/ledger.csv",
        "echo x >>data/ledger.csv",
        "echo x > data/ledger.csv",
        "echo x>>data/ledger.csv",
        "echo x >| data/ledger.csv",
        "echo x 2>>data/ledger.csv",
        "echo x 1> data/ledger.csv",
        "echo x &>>data/ledger.csv",
        "echo x &> data/ledger.csv",
        "echo x >&data/ledger.csv",
        "echo x > 'data/ledger.csv'",
        // with no command, or one that reads something else
        "> data/ledger.csv",
        ">>data/ledger.csv",
        ": >data/ledger.csv",
        "cat notes.md >>data/ledger.csv",
        "cat notes.md &> data/ledger.csv",
        "cat >>data/ledger.csv <<'EOF'\n3,300\nEOF",
        "echo x | cat >>data/ledger.csv",
        // commands judged for what they name: a target is not among it
        "awk 1 notes.md > data/ledger.csv",
        "python3 -c 'print(1)' > data/new.csv",
        "sort notes.md >> data/new.csv",
        "date > data/new.csv",
        // around compound commands, wrappers and scripts
        "{ echo a; echo b; } >>data/ledger.csv",
        "( echo a ) > data/ledger.csv",
        "for f in a b; do echo $f; done >>data/ledger.csv",
        "sh -c 'echo x >>data/ledger.csv'",
        "timeout 5 date > data/ledger.csv",
        "bash scripts/append.sh",
        // other ways to say the same file
        "cd data && echo x >>ledger.csv",
        "f=data/ledger.csv; echo x >>$f",
        "echo x >>data/ledg*.csv",
        "echo x >>ledger-link",
        // the built-in protected paths that do not decide veil's answers
        "echo x >>~/.cmdrvl/secrets/k",
    ]);
    // `cat notes.md` leaves a record of what it read, and no write leaves one
    for record in fixture.audit() {
        let path = record["path"].as_str().unwrap_or_default();
        assert!(path.ends_with("/notes.md"), "{record}");
    }
}

#[test]
fn a_target_veil_cannot_resolve_is_allowed_whatever_the_command() {
    let fixture = Fixture::new();
    fixture.assert_allowed(&[
        "echo x >\"$OUT\"",
        "echo x >>$OUT",
        "echo x > \"${OUT:-notes.md}\"",
        "echo x &> \"$OUT\"",
        "echo x >\"out-$(date +%F).log\"",
        ">\"$OUT\"",
        "exec >\"$OUT\"; echo x",
        "{ echo x; } > \"$OUT\"",
        "bash -c 'echo x > \"$OUT\"'",
        "bash scripts/to-variable.sh",
        // a reader, a filter or a transfer whose arguments are all known
        "cat notes.md > \"$OUT\"",
        "jq . notes.json > \"$OUT\"",
        "jq . notes.json >\"$OUT\"",
        "sed -n 1p notes.md 2> \"$OUT\"",
        "sort notes.md >> \"$OUT\"",
        "curl -sS https://example.invalid/x > \"$OUT\"",
        "false && OUT=notes.md; echo x >\"$OUT\"",
    ]);
}

/// A write on the line must not hide what the line reads: not a file it names,
/// and not an argument veil cannot resolve.
#[test]
fn what_the_same_line_reads_is_still_refused() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &[
            "cat data/ledger.csv >out.txt",
            "cat data/ledger.csv > data/copy.csv",
            "cat data/ledger.csv > \"$OUT\"",
            "cat > out.txt data/ledger.csv",
            "awk 1 data/ledger.csv > out.txt",
            "awk 1 > out.txt data/ledger.csv",
            "sort < data/ledger.csv > out.txt",
            "echo \"$(cat data/ledger.csv)\" > out.txt",
            "{ cat data/ledger.csv; } > out.txt",
            "cp data/ledger.csv out.txt 2> errors.txt",
            // `<>` opens the file for reading as well
            "echo x <>data/ledger.csv",
            "cat <> data/ledger.csv",
            // a quoted `>` is an argument, and the file after it is another
            "cut -f1 -d '>' data/ledger.csv",
            "sort -t '>' data/ledger.csv",
        ],
        "blocked by policy default",
    );
    fixture.assert_refused(
        &[
            "cat \"$OUT\" > out.txt",
            "jq . \"$OUT\" > out.txt",
            "jq . > out.txt \"$OUT\"",
            "awk 1 \"$OUT\" > \"$OUT\"",
            "cat <\"$OUT\" > out.txt",
            "d=data; mytool \"$UNKNOWN\" >data/shape.json",
            "d=data; mytool \"$UNKNOWN\" > \"$OUT\"",
            // where a `cd` may lead somewhere else, so may what is read there
            "cd \"$D\" && cat report.txt > out.txt",
            "false && D=.; cd \"$D\" && cat report.txt",
        ],
        "veil cannot",
    );
}

/// The user's settings are not there yet, and a link leads to where they would
/// be. Creating them could turn veil's answers off.
#[test]
fn a_redirect_that_would_change_what_veil_answers_is_refused() {
    let fixture = Fixture::new();
    let many: String = (0..300).map(|number| format!(" >out{number}")).collect();
    let commands = [
        "echo x > .veil.toml",
        "echo x > \"$D/.veil.toml\"",
        "echo x >~/.cmdrvl/config/veil/config.toml",
        "echo x >>$HOME/.cmdrvl/config/veil/config.toml",
        "echo x >settings-later",
        &format!("echo x{many} >.veil.toml"),
    ];
    fixture.assert_refused(&commands, "veil's configuration");

    // the number of files a command writes is no reason by itself
    fixture.assert_allowed(&[&format!("echo x{many}")]);

    user::write_config(
        &fixture.home(),
        "[policy]\ndefault = \"log\"\ndynamic_args = \"allow\"\n",
    );
    fixture.assert_refused(&commands, "veil's configuration");
}
