//! bd-1bk: a script file an interpreter is asked to run, read as the text it is.
//!
//! `python3 -c "open('data/x.csv')"` names its file inside the code and veil
//! reads that code. `python3 read.py` hides the same code in a file, which an
//! agent can write in three lines and run. When a command runs a script, veil
//! reads the file (the script is not protected data: the agent wrote it or could
//! have) and judges what is in it:
//!
//! - for Python, Node (also bun and deno), Ruby, Perl and R: the reads veil
//!   already finds in a `-c` string (`open(...)`, `read_csv(...)`,
//!   `readFileSync(...)`...) are direct reads, and each potential path in the
//!   file that is shaped like a path is named like a word of a command, which the
//!   path rule judges. A path built from literals (`os.path.join("data",
//!   "clients", "a.csv")`, `Path(BASE) / "a.csv"`, `f"{BASE}/a.csv"`,
//!   `BASE + "/a.csv"`, where `BASE` is assigned a literal) is worked out and
//!   named too;
//! - for `bash`, `sh`, `zsh` and `source`: the file is split into the commands it
//!   would run, each judged as if it had been typed, and those that run another
//!   script are followed.
//!
//! A file run by name (`./x.py`) is read when its first line names an
//! interpreter. A Python directory runs its `__main__.py`.
//!
//! This is best effort, and the remediation says so. A script that builds a path
//! at run time, takes it from the environment or a file, or imports a module
//! that does, is not seen; only an OS sandbox is airtight. A script file is
//! refused only for a protected path found in it. What veil cannot work out in
//! one, or does not read (a script larger than [`SCRIPT_LIMIT`], the 17th script
//! of one command), is logged; what the command string itself writes is typed
//! text and held to the stricter rules for it (bd-30b.2, [`Author`]).

use super::probes as fs;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use super::{
    ArgvPath, ArgvResolver, CommandExtraction, InterpreterKind, Origin, PathExposure,
    RedirectTarget, SUBSTITUTION, ScriptSource, ShellEnv, SimpleCommand, command_extraction,
    command_name, egress, exec, extract_interpreter_script_paths, home_directory,
    ignorable_system_path, interpreter_kind, is_plain_name, jq, lexical_path, normalize_candidates,
    path_shaped, sed, strip_redirection_words,
    written::{Author, Written},
};

/// The largest script veil reads, in bytes.
pub(super) const SCRIPT_LIMIT: u64 = 256 * 1024;

/// Scripts read for one Bash call, and the bytes of them. A script that runs a
/// script that runs a script is followed [`MAX_DEPTH`] deep.
const MAX_SCRIPTS: usize = 16;
const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_DEPTH: usize = 3;

/// How many of a script's words are checked against the filesystem. Past it a
/// word is compared with the protected patterns as text, which costs no stat
/// and cannot be crowded out by padding.
const FILESYSTEM_BUDGET: usize = 512;

/// The longest string or word veil treats as a path.
const MAX_TOKEN: usize = 4096;

/// What veil has read of the scripts one Bash call runs, and what the call
/// writes to files before it runs them (bd-4uy).
#[derive(Default)]
pub(super) struct Scripts {
    read: usize,
    bytes: u64,
    written: Written,
    pub(super) budget: std::rc::Rc<super::decompose::FileBudget>,
    pub(super) hook: bool,
}

impl Scripts {
    /// The writes of `commands`, which the scripts they run are read against.
    pub(super) fn collect_writes(&mut self, commands: &[SimpleCommand], cwd: &Path) {
        self.written.collect(commands, cwd, self.budget.author());
    }

    /// Whether what veil cannot work out in the text being read is a script
    /// file's, not the command string's (bd-30b.2).
    fn in_file(&self) -> bool {
        self.budget.author() == Author::File
    }
}

/// The script a simple command runs, when it runs one.
struct Run {
    kind: InterpreterKind,
    /// The program as typed.
    program: String,
    /// The script as typed.
    name: String,
    path: PathBuf,
}

/// Adds to `out` what the script `command` runs says it reads: nothing when the
/// command runs no script.
pub(super) fn inspect(
    command: &SimpleCommand,
    cwd: &Path,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    for run in sed_scripts(command, cwd, scripts) {
        inspect_sed(&run, cwd, env, depth, scripts, out);
    }
    inspect_jq(command, cwd, depth, scripts, out);
    inspect_inline(command, cwd, env, depth, scripts, out);
    inspect_awk(command, cwd, env, depth, scripts, out);

    let Some(run) = find_script(command, cwd, scripts) else {
        return;
    };
    let read = read_script(&run.path, run.kind, depth, scripts);

    if let Some((text, author)) = &read.text {
        let source = read.source(&run.name, cwd);
        let outer = scripts.budget.enter(*author);

        if run.kind == InterpreterKind::Shell {
            shell_commands(text, &source, env, depth, scripts, out, true);
        } else {
            let candidates =
                normalize_candidates(extract_interpreter_script_paths(run.kind, text), cwd);
            let argv_paths = path_words(run.kind, text, &candidates, cwd);
            let mut found = extraction(&run.program, &run.name, source.clone());

            if !candidates.is_empty() {
                found.exposure = PathExposure::ReadsContents;
            }
            found.candidates = candidates;
            found.argv_paths = argv_paths;
            found.argv_exposure = PathExposure::ReadsContents;
            out.push(found);

            // the commands the file hands to the shell, as if they were typed (bd-5iy)
            if let Some(language) = language_of(run.kind) {
                for line in exec::find(language, text).commands {
                    shell_commands(&line, &source, env, depth, scripts, out, false);
                }
            }
        }
        scripts.budget.enter(outer);
    }
    read.report_unknown(&run.program, &run.name, cwd, out);
}

fn language_of(kind: InterpreterKind) -> Option<exec::Language> {
    match kind {
        InterpreterKind::Python => Some(exec::Language::Python),
        InterpreterKind::Node => Some(exec::Language::Node),
        InterpreterKind::Perl => Some(exec::Language::Perl),
        InterpreterKind::Ruby => Some(exec::Language::Ruby),
        InterpreterKind::R => Some(exec::Language::R),
        InterpreterKind::Shell => None,
    }
}

// ---- command strings inside a program (bd-5iy) ------------------------------------

/// The programs `command` hands an interpreter in its own text: the code of `-c`
/// and `-e`, an awk program, or the here-document or here-string the interpreter
/// reads as its program.
fn inline_programs(command: &SimpleCommand) -> (Option<exec::Language>, Vec<String>) {
    let Some(program) = command.argv.first() else {
        return (None, Vec::new());
    };
    let name = command_name(program);
    let args = &command.handed_args();
    let found = exec::programs(name, args);
    let Some(language) = found.language else {
        return (None, Vec::new());
    };
    let mut texts = found.inline;

    if texts.is_empty()
        && let Some(kind) = interpreter_kind(name)
        && reads_program_from_stdin(kind, name, args)
    {
        // bash reads whichever comes last, so all of them are read
        texts.extend(command.heredoc_body.clone());
        texts.extend(command.here_strings().into_iter().map(str::to_owned));
        texts.extend(command.piped_program().map(str::to_owned));
    }
    (Some(language), texts)
}

/// The first call in the program a command runs that hands the shell a command
/// built at run time, as the program wrote it.
pub(super) fn inline_refusal(command: &SimpleCommand) -> Option<String> {
    let (language, texts) = inline_programs(command);
    let language = language?;

    texts
        .iter()
        .find_map(|text| exec::find(language, text).refused)
}

/// The commands the program in a command's own text runs, each judged as if it
/// had been typed, and the scripts those run. What a program builds at run time
/// is refused by [`inline_refusal`], not here.
fn inspect_inline(
    command: &SimpleCommand,
    cwd: &Path,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    let (language, texts) = inline_programs(command);
    let Some(language) = language else {
        return;
    };
    if depth >= MAX_DEPTH {
        // A program nested past the levels veil follows is as unknown as text it
        // cannot parse: it is reported opaque, as the decomposer reports a shell
        // string nested too deep, never read as running nothing.
        if texts
            .iter()
            .any(|text| !exec::find(language, text).commands.is_empty())
        {
            let mut found = command_extraction(command, cwd, false);

            found.origin = Origin::Wrapper;
            found.opaque = true;
            found.in_file = scripts.in_file();
            out.push(found);
        }
        return;
    }

    for text in texts {
        for line in exec::find(language, &text).commands {
            typed_commands(&line, cwd, env, depth, scripts, out);
        }
    }
}

/// A command line a program hands the shell, as `extract_bash_commands` would
/// extract it. It is part of what was typed, so a word veil cannot resolve in it
/// is judged as it would be there.
fn typed_commands(
    line: &str,
    cwd: &Path,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    let inner_env = ShellEnv {
        cwd: Some(cwd.to_path_buf()),
        home: env.home.clone(),
    };

    let (commands, stop) = super::decompose::decompose_bounded(
        line,
        &inner_env,
        (depth > 0).then(|| scripts.budget.clone()),
        false,
    );
    scripts.collect_writes(&commands, cwd);

    for inner in commands {
        let inner_cwd = inner.cwd.as_deref().unwrap_or(cwd);
        let mut found = command_extraction(&inner, inner_cwd, false);

        // run by the interpreter, as `sh -c` runs its string. Text veil cannot
        // analyse comes back opaque from `command_extraction`.
        found.origin = Origin::Wrapper;
        found.in_file = scripts.in_file();
        if found.opaque {
            found.shell_stop = stop;
        }
        out.push(found);

        if !inner.is_opaque() {
            inspect(&inner, inner_cwd, env, depth + 1, scripts, out);
        }
    }
}

/// The program files of an awk command: `awk -f read.awk`, or `./read.awk` with
/// `#!/usr/bin/awk -f` on its first line. What is in them is read as the text of
/// a script, for the paths it names and the commands it runs.
fn inspect_awk(
    command: &SimpleCommand,
    cwd: &Path,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    let Some(program) = command.argv.first() else {
        return;
    };
    let args = &command.handed_args();
    let mut names = if exec::is_awk(command_name(program)) {
        exec::programs(command_name(program), args).files
    } else {
        Vec::new()
    };

    if names.is_empty()
        && program.contains('/')
        && usable(program)
        && shebang_program_in(&locate(program, cwd), &scripts.written)
            .is_some_and(|name| exec::is_awk(&name))
    {
        names.push(program.clone());
    }

    for name in names.into_iter().filter(|name| usable(name)) {
        let read = read_script(&locate(&name, cwd), InterpreterKind::Shell, depth, scripts);

        if let Some((text, author)) = &read.text {
            let source = read.source(&name, cwd);
            let outer = scripts.budget.enter(*author);
            let mut found = extraction(program, &name, source.clone());

            // awk's strings are the double-quoted kind, and `#` starts a comment
            found.argv_paths = path_words(InterpreterKind::Perl, text, &[], cwd);
            found.argv_exposure = PathExposure::ReadsContents;
            out.push(found);

            for line in exec::find(exec::Language::Awk, text).commands {
                shell_commands(&line, &source, env, depth, scripts, out, false);
            }
            scripts.budget.enter(outer);
        }
        read.report_unknown(program, &name, cwd, out);
    }
}

/// The commands a shell script runs, each as `extract_bash_commands` would
/// extract it, then the scripts those run. A word veil cannot resolve is not an
/// argument to judge here: scripts are full of `$1` and `"$f"`, and the
/// dynamic-argument stance is for what the person typed.
fn shell_commands(
    text: &str,
    source: &ScriptSource,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
    file: bool,
) {
    let cwd = source.run_in.as_path();
    let inner_env = ShellEnv {
        cwd: Some(cwd.to_path_buf()),
        home: env.home.clone(),
    };

    let (commands, stop) = super::decompose::decompose_file(
        text,
        &inner_env,
        scripts.budget.clone(),
        file,
        scripts.hook,
    );
    scripts.written.collect_bounded(
        &commands,
        cwd,
        scripts.budget.author(),
        Some(&scripts.budget),
    );
    let stop = stop.or_else(|| {
        scripts
            .budget
            .exhausted()
            .map(|cause| super::decompose::ShellStop::new(cause, "", None))
    });
    let mut has_tail = false;

    for inner in commands {
        if inner.argv.is_empty() && !inner.is_opaque() {
            continue;
        }
        let inner_cwd = inner.cwd.as_deref().unwrap_or(cwd);
        if scripts.budget.probes_exhausted() {
            break;
        }
        let mut found = command_extraction(&inner, inner_cwd, false);

        found.origin = Origin::Script;
        found.script = Some(ScriptSource {
            run_in: inner_cwd.to_path_buf(),
            ..source.clone()
        });
        found.unresolved.clear();
        found.cwd_unresolved = false;
        // nor is a target veil cannot resolve, which is one of those words
        found
            .redirect_targets
            .retain(|target| matches!(target, RedirectTarget::File(_)));
        // Keep the decomposer's opaque tail. Dropping it would let a protected
        // read after an unbalanced construct or the segment cap disappear.
        found.opaque = inner.is_opaque();
        if found.opaque {
            found.shell_stop = stop;
            has_tail = true;
        }
        found.dynamic_strict = false;
        found.in_file = scripts.in_file();
        out.push(found);

        if !inner.is_opaque() {
            inspect(&inner, inner_cwd, env, depth + 1, scripts, out);
        }
    }
    if !has_tail && let Some(stop) = stop {
        let mut found = command_extraction(&SimpleCommand::opaque(), cwd, false);
        found.origin = Origin::Script;
        found.script = Some(source.clone());
        found.shell_stop = Some(stop);
        found.in_file = scripts.in_file();
        out.push(found);
    }
}

/// A sed script file a command runs: `sed -f read.sed`, or `./read.sed` with
/// `#!/usr/bin/sed -f` on its first line (bd-xu0).
struct SedRun {
    /// The program as typed.
    program: String,
    /// The script file as typed.
    name: String,
    path: PathBuf,
}

/// The sed script files `command` runs: every `-f` and `--file` of a `sed`, the
/// file `-f -` has redirected in, or a file run by name whose first line names
/// sed. Empty for any other command.
fn sed_scripts(command: &SimpleCommand, cwd: &Path, scripts: &Scripts) -> Vec<SedRun> {
    let Some(program) = command.argv.first() else {
        return Vec::new();
    };
    let args = &command.handed_args();

    if sed::is_sed(command_name(program)) {
        let operands = sed::script_file_operands(args);
        let mut names = operands.named;
        if operands.stdin {
            names.extend(command.redirects_in.iter().cloned());
        }

        return names
            .into_iter()
            .filter(|name| usable(name))
            .map(|name| SedRun {
                program: program.clone(),
                path: locate(&name, cwd),
                name,
            })
            .collect();
    }

    if program.contains('/') && usable(program) {
        let path = locate(program, cwd);

        if shebang_program_in(&path, &scripts.written).is_some_and(|name| sed::is_sed(&name)) {
            return vec![SedRun {
                program: program.clone(),
                name: program.clone(),
                path,
            }];
        }
    }
    Vec::new()
}

/// What a sed script file names, as the commands a script on the command line
/// would be judged: `r` and `R` are direct reads, `w`, `W` and the `w` flag are
/// named paths, and a command `e` spells out is one the script runs. A file veil
/// cannot parse, or one that runs a command, is as opaque as a word it cannot
/// resolve.
fn inspect_sed(
    run: &SedRun,
    cwd: &Path,
    env: &ShellEnv,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    // a sed script is a plain file: only Python runs a directory
    let read = read_script(&run.path, InterpreterKind::Shell, depth, scripts);

    if let Some((text, author)) = &read.text {
        let named = sed::file_script_files(text);
        let source = read.source(&run.name, cwd);
        let mut found = extraction(&run.program, &run.name, source.clone());

        found.candidates = normalize_candidates(named.reads, cwd);
        if !found.candidates.is_empty() {
            found.exposure = PathExposure::ReadsContents;
        }
        found.config_writes = super::config_writes::script_file_writes(
            &named.writes,
            cwd,
            super::home_directory().as_deref(),
        );
        found.argv_paths = named_paths(&named.writes, cwd);
        found.argv_exposure = PathExposure::ReadsContents;
        if named.refused.is_some() {
            // Said in the reason as the script file: its text is not shown.
            found
                .unresolved
                .push(format!("the sed script in {}", run.name));
            found.dynamic_strict = true;
            found.in_file = *author == Author::File;
        }
        out.push(found);

        let outer = scripts.budget.enter(*author);
        for line in named.commands.iter().filter(|line| !line.is_empty()) {
            shell_commands(line, &source, env, depth, scripts, out, false);
        }
        scripts.budget.enter(outer);
    }
    read.report_unknown(&run.program, &run.name, cwd, out);
}

/// A jq file whose imports are read: the program file of `-f`, or a module an
/// import may load.
#[derive(Clone)]
struct JqFile {
    /// As typed, or as the module search spells it.
    name: String,
    /// How many files that import files lead to this one.
    level: usize,
}

/// The most candidate module files one jq command queues. Each import of each
/// file names a handful, and a file that exists adds its own.
const MAX_JQ_QUEUE: usize = 2048;

/// The files a jq program file, and the jq modules an import loads, name in turn
/// (bd-3h5). What an inline program names is added by `command_extraction`; the
/// modules it includes are read here, since a module can import a data file as
/// well (`include "evil"` where evil.jq says `import "secret" as $d;`).
///
/// jq looks for a module in several places and stops at the first, but veil reads
/// every candidate that exists: a file jq would not have loaded can only add
/// names to judge, never hide one. A file veil cannot read in full, or whose
/// prelude it cannot parse, is as opaque as an unresolved word.
fn inspect_jq(
    command: &SimpleCommand,
    cwd: &Path,
    depth: usize,
    scripts: &mut Scripts,
    out: &mut Vec<CommandExtraction>,
) {
    let Some(program) = command.argv.first() else {
        return;
    };
    if !jq::is_jq(command_name(program)) {
        return;
    }

    let line = jq::command_line(&command.handed_args());
    let home = home_directory();
    let mut queue: Vec<JqFile> = Vec::new();

    match (&line.program_file, &line.program) {
        (Some(file), _) if usable(file) => queue.push(JqFile {
            name: file.clone(),
            level: 0,
        }),
        (None, Some(text)) => {
            let found = jq::prelude(text);
            let modules =
                jq::module_candidates(&found.imports, &line.libraries, ".", home.as_deref());
            queue.extend(modules.into_iter().map(|name| JqFile { name, level: 1 }));
        }
        _ => {}
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut next = 0;

    while let Some(file) = queue.get(next).cloned() {
        next += 1;

        let located = locate(&file.name, cwd);
        let key = fs::canonicalize(&located).unwrap_or_else(|_| located.clone());
        if !seen.insert(key) {
            continue;
        }

        let read = read_script(
            &located,
            InterpreterKind::Shell,
            depth + file.level,
            scripts,
        );

        if let Some((text, author)) = &read.text {
            let found = jq::prelude(text);
            // The imports of a file are searched from the working directory
            // and the `-L` directories; its own directory is the base of a
            // relative `search`.
            let directory = match file.name.rsplit_once('/') {
                Some(("", _)) => "/",
                Some((directory, _)) => directory,
                None => ".",
            };
            let mut named: Vec<String> = Vec::new();
            for import in &found.imports {
                named.extend(jq::candidates(
                    import,
                    &line.libraries,
                    directory,
                    home.as_deref(),
                ));
            }

            let mut extracted = extraction(program, &file.name, read.source(&file.name, cwd));
            extracted.argv_paths = named_paths(&named, cwd);
            extracted.argv_exposure = PathExposure::ReadsContents;
            if found.refused {
                // Said in the reason as the file: its text is not shown.
                extracted
                    .unresolved
                    .push(format!("the jq program in {}", file.name));
                extracted.dynamic_strict = true;
                extracted.in_file = *author == Author::File;
            }
            out.push(extracted);

            if queue.len() < MAX_JQ_QUEUE {
                let modules = jq::module_candidates(
                    &found.imports,
                    &line.libraries,
                    directory,
                    home.as_deref(),
                );
                queue.extend(modules.into_iter().map(|name| JqFile {
                    name,
                    level: file.level + 1,
                }));
            }
        }
        read.report_unknown(program, &file.name, cwd, out);
    }
}

/// Paths a script names that are paths whether or not a file is there, resolved
/// like the words of a command: the first [`FILESYSTEM_BUDGET`] against the
/// filesystem, the rest as text.
fn named_paths(names: &[String], cwd: &Path) -> Vec<ArgvPath> {
    let mut found: Vec<ArgvPath> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut resolver = ArgvResolver::new(cwd);

    for (index, name) in names.iter().enumerate() {
        let resolved = index < FILESYSTEM_BUDGET;
        let path = if resolved {
            resolver.resolve(name, false)
        } else {
            lexical_path(name, cwd)
        };
        let Some(path) = path else {
            continue;
        };

        if !ignorable_system_path(&path) && seen.insert(path.clone()) {
            found.push(ArgvPath {
                path,
                resolved,
                of_pattern: false,
                written: false,
            });
        }
    }
    found
}

/// An extraction that names the script and nothing else; the caller fills in
/// what was found in it.
fn extraction(program: &str, name: &str, source: ScriptSource) -> CommandExtraction {
    CommandExtraction {
        origin: Origin::Script,
        search_suffix: None,
        argv: vec![program.to_owned(), name.to_owned()],
        exposure: PathExposure::None,
        candidates: Vec::new(),
        argv_paths: Vec::new(),
        argv_exposure: PathExposure::None,
        argv_scans_directories: false,
        argv_directory_use: super::DirectoryUse::Shown,
        unresolved: Vec::new(),
        cwd_unresolved: false,
        opaque: false,
        shell_stop: None,
        in_file: false,
        dynamic_strict: false,
        assigned_paths: Vec::new(),
        egress: false,
        only_sends: false,
        script: Some(source),
        write_targets: Vec::new(),
        redirect_targets: Vec::new(),
        config_writes: Vec::new(),
        lookup_changed: false,
    }
}

/// An extraction for a script that is written with text veil cannot see
/// (bd-4uy): it is run, and what it reads is not known, as for a word veil
/// cannot resolve. The dynamic-argument stance decides when the command string
/// writes it.
fn computed(program: &str, name: &str, source: ScriptSource, author: Author) -> CommandExtraction {
    let mut found = extraction(program, name, source);

    found.in_file = author == Author::File;
    found.unresolved.push(if found.in_file {
        format!("{name}, which a script may write first with text veil cannot see")
    } else {
        format!("{name}, a script this command string writes with text veil cannot see")
    });
    found.dynamic_strict = true;
    found
}

// ---- which script a command runs --------------------------------------------

fn find_script(command: &SimpleCommand, cwd: &Path, scripts: &Scripts) -> Option<Run> {
    let program = command.argv.first()?;
    let base = command_name(program);
    // in `bash > out read.sh` the script is read.sh
    let args = &command.handed_args();

    if let Some(kind) = interpreter_kind(base) {
        let name = match script_operand(kind, base, args) {
            Operand::File(name) => name.to_owned(),
            // `python3 < read.py`: the file on standard input is the script
            Operand::Stdin => command
                .redirects_in
                .iter()
                .find(|word| usable(word))?
                .clone(),
            Operand::Inline => return None,
        };
        return Some(Run {
            kind,
            program: program.clone(),
            path: locate(&name, cwd),
            name,
        });
    }

    if matches!(base, "source" | ".") {
        let name = strip_redirection_words(args)
            .into_iter()
            .find(|word| usable(word))?;
        return Some(Run {
            kind: InterpreterKind::Shell,
            program: program.clone(),
            path: locate(name, cwd),
            name: name.to_owned(),
        });
    }

    if !usable(program) {
        return None;
    }
    let path = locate(program, cwd);

    // `./x.py`: a file run by name runs under the interpreter on its first line.
    let by_first_line = if program.contains('/') {
        shebang_kind_in(&path, &scripts.written).or_else(|| {
            // text veil cannot see has no first line to read: run by name, it is
            // a script whose text is unknown
            let writes = scripts.written.find(&path, fs::metadata(&path).is_ok());
            (writes.unseen.is_some() || writes.guess.is_some()).then_some(InterpreterKind::Shell)
        })
    } else {
        None
    };
    // `uv run read.py`, `deno run read.ts`: veil sees through the wrapper to the
    // file it runs, which the wrapper hands to the interpreter its extension names.
    let by_extension = if command.origin == Origin::Wrapper {
        extension_kind(&path)
    } else {
        None
    };
    let kind = by_first_line.or(by_extension)?;

    Some(Run {
        kind,
        program: program.clone(),
        name: program.clone(),
        path,
    })
}

/// The interpreter that runs a file with this extension.
fn extension_kind(path: &Path) -> Option<InterpreterKind> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();

    match extension.as_str() {
        "py" => Some(InterpreterKind::Python),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Some(InterpreterKind::Node),
        "rb" => Some(InterpreterKind::Ruby),
        "pl" => Some(InterpreterKind::Perl),
        "r" => Some(InterpreterKind::R),
        _ => None,
    }
}

pub(super) fn locate(name: &str, cwd: &Path) -> PathBuf {
    let path = Path::new(name);

    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// A word that names one file: not a variable, a substitution or a glob.
pub(super) fn usable(word: &str) -> bool {
    !word.is_empty() && !word.contains(['$', SUBSTITUTION, '*', '?', '[', '`'])
}

/// How an interpreter's command line is read: the options that take the next
/// word as their value, those after which no script file follows (the code is
/// in the command, or comes from a module or standard input), and whether the
/// script comes after a subcommand.
struct Options {
    with_value: &'static [&'static str],
    inline: &'static [&'static str],
    subcommand: Subcommand,
}

enum Subcommand {
    None,
    /// `bun run x.ts`, or `bun x.ts`.
    Optional(&'static str),
    /// `deno run x.ts`; any other subcommand runs no script file.
    Required(&'static str),
}

fn options(kind: InterpreterKind, name: &str) -> Options {
    match (kind, name) {
        (InterpreterKind::Python, _) => Options {
            with_value: &["-W", "-X", "-Q", "--check-hash-based-pycs"],
            inline: &["-c", "-m"],
            subcommand: Subcommand::None,
        },
        (InterpreterKind::Node, "bun") => Options {
            with_value: &[
                "--cwd",
                "--config",
                "--preload",
                "-r",
                "--env-file",
                "--port",
            ],
            inline: &["-e", "--eval", "-p", "--print"],
            subcommand: Subcommand::Optional("run"),
        },
        (InterpreterKind::Node, "deno") => Options {
            with_value: &[
                "-c",
                "--config",
                "--import-map",
                "--lock",
                "--cert",
                "--location",
                "--seed",
                "--v8-flags",
            ],
            inline: &[],
            subcommand: Subcommand::Required("run"),
        },
        (InterpreterKind::Node, _) => Options {
            with_value: &[
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--conditions",
                "-C",
                "--input-type",
                "--env-file",
                "--title",
            ],
            inline: &["-e", "--eval", "-p", "--print"],
            subcommand: Subcommand::None,
        },
        (InterpreterKind::Ruby, _) => Options {
            with_value: &["-r", "-I", "-C", "-E"],
            inline: &["-e"],
            subcommand: Subcommand::None,
        },
        (InterpreterKind::Perl, _) => Options {
            with_value: &["-I", "-M", "-m"],
            inline: &["-e", "-E"],
            subcommand: Subcommand::None,
        },
        (InterpreterKind::R, _) => Options {
            with_value: &[],
            inline: &["-e"],
            subcommand: Subcommand::None,
        },
        (InterpreterKind::Shell, _) => Options {
            // a shell bundles its options: see `shell_option_values`
            with_value: &[],
            inline: &["-c"],
            subcommand: Subcommand::None,
        },
    }
}

/// Where an interpreter's code is.
#[derive(Debug, Eq, PartialEq)]
enum Operand<'a> {
    /// In a file the command names.
    File(&'a str),
    /// In the command itself (`-c`, `-e`), or in a module or a file veil cannot
    /// name: there is no script file to read.
    Inline,
    /// On standard input, which `python3 < read.py` fills from a file.
    Stdin,
}

/// Whether an interpreter run with `args` takes its program from standard
/// input: it names no script, or names standard input itself.
pub(super) fn reads_program_from_stdin(kind: InterpreterKind, name: &str, args: &[String]) -> bool {
    if kind == InterpreterKind::Shell && has_stdin_flag(name, args) {
        return true;
    }
    match script_operand(kind, name, args) {
        Operand::Stdin => true,
        Operand::File(path) => matches!(path, "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0"),
        Operand::Inline => false,
    }
}

/// `bash -s a b`: with `-s` the words after the options are parameters, not a
/// script.
fn has_stdin_flag(shell: &str, args: &[String]) -> bool {
    let mut index = 0;

    while let Some(word) = args.get(index).map(String::as_str) {
        if word == "--" || word.len() < 2 || !word.starts_with(['-', '+']) {
            return false;
        }
        if !word.starts_with("--") && word.starts_with('-') && word.contains('s') {
            return true;
        }
        index += 1 + shell_option_values(shell, word, &args[index + 1..]);
    }
    false
}

/// How many of the words `following` a shell's option are that option's values.
/// In `bash -euo pipefail` the `o` takes `pipefail`, and every further `o` in
/// the bundle takes one more.
///
/// A word that looks like an option is never taken: bash refuses one as a name,
/// so nothing runs, and ksh reads it as an option (`ksh -eo -c '...'` runs).
pub(super) fn shell_option_values<T: AsRef<str>>(
    shell: &str,
    option: &str,
    following: &[T],
) -> usize {
    let bundle = option.strip_prefix(['-', '+']).unwrap_or_default();
    let values = if matches!(option, "--rcfile" | "--init-file") {
        1
    } else if option.starts_with("--") {
        0
    } else if matches!(shell, "zsh" | "ksh") {
        // these also take the name attached, as in `-oerrexit`
        usize::from(bundle.ends_with(['o', 'O']))
    } else {
        bundle.chars().filter(|c| matches!(c, 'o' | 'O')).count()
    };
    following
        .iter()
        .take(values)
        .take_while(|word| !word.as_ref().starts_with(['-', '+']))
        .count()
}

/// The script file among an interpreter's arguments: the first word that is not
/// an option or an option's value.
fn script_operand<'a>(kind: InterpreterKind, name: &str, args: &'a [String]) -> Operand<'a> {
    let options = options(kind, name);
    let words = strip_redirection_words(args);
    let mut index = 0;
    let mut options_ended = false;
    let mut subcommand_seen = false;

    while index < words.len() {
        let word = words[index];
        index += 1;

        if !options_ended && word == "--" {
            options_ended = true;
            continue;
        }

        let shell = kind == InterpreterKind::Shell;
        let option = word.starts_with('-') || (shell && word.starts_with('+'));
        if !options_ended && option && word.len() > 1 {
            // `-cCODE`, `-mmodule`: the value attached to a short option.
            let attached =
                |flag: &&str| flag.len() == 2 && !flag.starts_with("--") && word.starts_with(*flag);
            if options.inline.contains(&word) || options.inline.iter().any(attached) {
                return Operand::Inline;
            }
            if shell {
                index += shell_option_values(name, word, &words[index..]);
            } else if options.with_value.contains(&word) {
                index += 1;
            }
            continue;
        }

        if word == "-" {
            return Operand::Stdin;
        }

        match options.subcommand {
            Subcommand::Required(subcommand) if !subcommand_seen => {
                if word != subcommand {
                    return Operand::Inline;
                }
                subcommand_seen = true;
                continue;
            }
            Subcommand::Optional(subcommand) if !subcommand_seen => {
                subcommand_seen = true;
                if word == subcommand {
                    continue;
                }
            }
            _ => {}
        }

        return if usable(word) {
            Operand::File(word)
        } else {
            Operand::Inline
        };
    }

    Operand::Stdin
}

/// The interpreter named on the first line of a file run by name, when it is one
/// veil reads: `#!/usr/bin/env python3`, `#!/bin/bash`.
/// A file the command string writes is read as written (bd-4uy).
fn shebang_kind_in(path: &Path, written: &Written) -> Option<InterpreterKind> {
    interpreter_kind(&shebang_program_in(path, written)?)
}

/// [`shebang_program`] of a file the command string writes first, as written.
fn shebang_program_in(path: &Path, written: &Written) -> Option<String> {
    match written.first_line(path) {
        Some(line) if line.starts_with("#!") => program_of_line(&line[2..]),
        _ => shebang_program(path),
    }
}

/// The program named on the first line of a file run by name, `env` looked
/// through: `python3` for `#!/usr/bin/env -S python3 -u`, `sed` for
/// `#!/usr/bin/sed -f`.
fn shebang_program(path: &Path) -> Option<String> {
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut head = [0u8; 256];
    let length = fs::open(path).ok()?.read(&mut head).ok()?;
    let first_line = head[..length]
        .strip_prefix(b"#!")?
        .split(|byte| *byte == b'\n')
        .next()?;
    program_of_line(&String::from_utf8_lossy(first_line))
}

/// The program a first line names, after its `#!`.
fn program_of_line(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    let mut program = command_name(words.next()?);

    if program == "env" {
        // `#!/usr/bin/env -S python3 -u`, `#!/usr/bin/env FOO=1 python3`
        let named = words.find(|word| !word.starts_with('-') && !word.contains('='))?;
        program = command_name(named);
    }

    Some(program.to_owned())
}

// ---- reading it -------------------------------------------------------------

/// A script file as it is on disk.
enum Contents {
    Text(String),
    /// A script that is there and that veil did not read; why.
    Unread(String),
    /// Not a file veil reads: nothing by that name, a pipe, a directory.
    Nothing,
}

/// What veil knows of a script a command runs. The text and what is unknown go
/// side by side: a protected path in the part veil read is still one the script
/// names, whatever the rest holds.
#[derive(Debug, Default)]
struct Reading {
    path: PathBuf,
    text: Option<(String, Author)>,
    /// Parts veil did not read, and why.
    unread: Vec<(String, Author)>,
    /// The file is written with text veil cannot see (bd-4uy), or may be.
    computed: Option<Author>,
}

impl Reading {
    fn source(&self, name: &str, cwd: &Path) -> ScriptSource {
        ScriptSource {
            name: name.to_owned(),
            path: fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone()),
            run_in: cwd.to_path_buf(),
            unread: None,
        }
    }

    /// Adds to `out` what `program`, which runs the script as `name`, runs that
    /// veil does not know.
    fn report_unknown(
        self,
        program: &str,
        name: &str,
        cwd: &Path,
        out: &mut Vec<CommandExtraction>,
    ) {
        if self.unread.is_empty() && self.computed.is_none() {
            return;
        }
        let source = self.source(name, cwd);

        for (why, author) in self.unread {
            let mut found = extraction(program, name, source.clone());
            found.in_file = author == Author::File;
            found.script = Some(ScriptSource {
                unread: Some(why),
                ..source.clone()
            });
            out.push(found);
        }
        if let Some(author) = self.computed {
            out.push(computed(program, name, source, author));
        }
    }
}

/// A script as it will be when the command runs it: the text on disk, and the text
/// the command string writes to the file before it runs it. Both are read, since
/// the write may not happen (`false && printf ... > x`), or may come after a run
/// in a loop.
fn read_script(path: &Path, kind: InterpreterKind, depth: usize, scripts: &mut Scripts) -> Reading {
    let (path, contents) = read_file(path, kind, depth, scripts);
    let on_disk = !matches!(contents, Contents::Nothing);
    let writes = scripts.written.find(&path, on_disk);
    let mut found = Reading {
        path,
        // Only a run that was typed is held to a guess about which file a typed
        // command wrote: `bash build.sh >"$LOG"` runs what the build makes.
        computed: writes.unseen.max(
            writes
                .guess
                .map(|author| author.min(scripts.budget.author())),
        ),
        ..Reading::default()
    };

    match contents {
        Contents::Text(text) => found.text = Some((text, Author::File)),
        Contents::Unread(why) => found.unread.push((why, Author::File)),
        Contents::Nothing => {}
    }
    let Some((written, author)) = writes.text else {
        return found;
    };

    let on_disk = found.text.as_ref().map_or("", |(text, _)| text);
    let gap = if on_disk.is_empty() || on_disk.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let size = (on_disk.len() + gap.len() + written.len()) as u64;
    if size > SCRIPT_LIMIT {
        found.unread.push((too_large(size), author));
        return found;
    }
    // the text on disk was counted when it was read
    if found.text.is_none() {
        if depth >= MAX_DEPTH
            || scripts.read >= MAX_SCRIPTS
            || scripts.bytes + size > MAX_SCRIPT_BYTES
        {
            found.unread.push((beyond_followed(), author));
            return found;
        }
        scripts.read += 1;
    }
    scripts.bytes += written.len() as u64;
    found.text = Some((format!("{on_disk}{gap}{written}"), author));
    found
}

fn beyond_followed() -> String {
    format!(
        "is more script than veil follows for one command ({MAX_DEPTH} levels, \
         {MAX_SCRIPTS} scripts, {MAX_SCRIPT_BYTES} bytes)"
    )
}

/// The file as it is on disk.
fn read_file(
    path: &Path,
    kind: InterpreterKind,
    depth: usize,
    scripts: &mut Scripts,
) -> (PathBuf, Contents) {
    let mut path = path.to_path_buf();
    let Ok(mut metadata) = fs::metadata(&path) else {
        return (path, Contents::Nothing);
    };

    if metadata.is_dir() && kind == InterpreterKind::Python {
        // `python3 pkg/` runs `pkg/__main__.py`
        path.push("__main__.py");
        match fs::metadata(&path) {
            Ok(inner) => metadata = inner,
            Err(_) => return (path, Contents::Nothing),
        }
    }
    if !metadata.is_file() {
        return (path, Contents::Nothing);
    }

    let size = metadata.len();
    if size > SCRIPT_LIMIT {
        return (path, Contents::Unread(too_large(size)));
    }
    if depth >= MAX_DEPTH || scripts.read >= MAX_SCRIPTS || scripts.bytes + size > MAX_SCRIPT_BYTES
    {
        return (path, Contents::Unread(beyond_followed()));
    }

    let Ok(file) = fs::open(&path) else {
        return (path, Contents::Nothing);
    };
    let mut buffer = Vec::new();
    // one byte more than the limit shows a file that grew since it was measured
    if file
        .take(SCRIPT_LIMIT + 1)
        .read_to_end(&mut buffer)
        .is_err()
    {
        return (path, Contents::Nothing);
    }
    if buffer.len() as u64 > SCRIPT_LIMIT {
        return (path, Contents::Unread(too_large(buffer.len() as u64)));
    }

    scripts.read += 1;
    scripts.bytes += buffer.len() as u64;
    let text = String::from_utf8_lossy(&buffer).into_owned();
    (path, Contents::Text(text))
}

fn too_large(size: u64) -> String {
    format!("is {size} bytes, more than the {SCRIPT_LIMIT} bytes veil reads")
}

// ---- the paths in a script --------------------------------------------------

/// A word of a script that may name a path. `certain` words have a slash: they
/// name a path whether or not one exists. The rest name one only if it exists.
struct Word {
    text: String,
    certain: bool,
}

/// The paths a script names, resolved, with the most telling first: what the
/// script builds from literals, then the strings and words with a slash, then
/// the bare file names. The first [`FILESYSTEM_BUDGET`] are checked against the
/// filesystem; the rest are compared with the protected patterns as text.
fn path_words(kind: InterpreterKind, text: &str, already: &[PathBuf], cwd: &Path) -> Vec<ArgvPath> {
    let mut found = Vec::new();
    let mut seen: HashSet<PathBuf> = already.iter().cloned().collect();
    let mut resolver = ArgvResolver::new(cwd);
    let mut budget = FILESYSTEM_BUDGET;

    for word in words(kind, text) {
        let resolved = budget > 0;
        let path = if resolved {
            budget -= 1;
            resolver.resolve(&word.text, !word.certain)
        } else {
            lexical_path(&word.text, cwd)
        };
        let Some(path) = path else {
            continue;
        };

        if ignorable_system_path(&path) || !seen.insert(path.clone()) {
            continue;
        }
        found.push(ArgvPath {
            path,
            resolved,
            of_pattern: false,
            written: false,
        });
    }

    found
}

fn words(kind: InterpreterKind, text: &str) -> Vec<Word> {
    let mut spans = Vec::new();
    let mut tokens = lex_with_spans(kind, text, &mut spans);
    let mut excluded = Vec::new();
    if !spans.is_empty() {
        let remote = remote_directory_default(&tokens);
        let s3 = s3_literals(text, &tokens, &spans);
        for (index, span) in spans {
            let Tok::Str(value) = &tokens[index] else {
                continue;
            };
            let literal = &text[span.clone()];
            let docstring = index == 0
                && (literal.starts_with("\"\"\"") || literal.starts_with("'''"))
                && value.contains(char::is_whitespace)
                && tokens.iter().enumerate().all(|(i, token)| {
                    !matches!(token, Tok::Ident(name) if name == "__doc__")
                        || matches!(&tokens[..i],
                            [.., Tok::Ident(parser), Tok::Punct(b'('), Tok::Ident(key), Tok::Punct(b'=')]
                            if parser == "ArgumentParser" && key == "description")
                })
                && text[span.end..]
                    .lines()
                    .next()
                    .is_none_or(|line| line.trim().is_empty());
            if docstring || remote == Some(index) || s3.contains(&index) {
                excluded.push(span);
                tokens[index] = Tok::Punct(b';');
            }
        }
    }
    let folder = Folder::new(&tokens);
    let mut words: Vec<Word> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |word: &str, certain: bool| {
        let word = word.trim_end_matches('.');

        if word.is_empty()
            || word.len() > MAX_TOKEN
            || word.contains('$')
            || !word.bytes().any(|byte| byte.is_ascii_alphanumeric())
            || !seen.insert(word.to_owned())
        {
            return;
        }
        words.push(Word {
            text: word.to_owned(),
            certain,
        });
    };

    // what the script builds out of literals
    for built in folder.built() {
        add(&built, built.contains('/'));
    }

    // a string that is shaped like a path, whole: it may hold spaces
    for token in &tokens {
        if let Tok::Str(content) = token
            && path_shaped(content)
        {
            add(content, content.contains('/'));
        }
    }

    // any word of the text, comments and all: no reading of the syntax is
    // needed to see `data/clients/a.csv`, and none can be led astray
    let mut bare: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut visible = Vec::new();
    for span in excluded {
        visible.push(&text[start..span.start]);
        start = span.end;
    }
    visible.push(&text[start..]);
    for word in visible
        .into_iter()
        .flat_map(|part| part.split(is_separator))
    {
        if word.contains('/') {
            add(word, true);
        } else if path_shaped(word) || is_dotfile(word) {
            bare.push(word);
        }
    }
    for word in bare {
        add(word, false);
    }

    // a quoted name with no slash or extension: `"credentials"`, `"id_rsa"`
    for token in &tokens {
        if let Tok::Str(content) = token
            && content.len() <= 255
            && is_plain_name(content)
        {
            add(content, false);
        }
    }

    words
}

fn is_separator(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '\'' | '"'
                | '`'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | ','
                | ';'
                | '='
                | '|'
                | '&'
                | '!'
                | '*'
                | '?'
                | '#'
                | ':'
                | '\\'
                | '+'
                | '@'
                | '^'
        )
}

/// `.env`, `.netrc`: a name that starts with a dot and is more than dots.
fn is_dotfile(word: &str) -> bool {
    word.len() > 1
        && word.starts_with('.')
        && word.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && is_plain_name(word)
}

// ---- reading the syntax just far enough to build paths ------------------------

// Exclude only the literal from both scans. Its binding must be unused or
// used exclusively as the source of a recognizable S3 download (bd-0evh).
fn s3_literals(
    text: &str,
    tokens: &[Tok],
    spans: &[(usize, std::ops::Range<usize>)],
) -> HashSet<usize> {
    let mut ignored = HashSet::new();
    if !spans
        .iter()
        .any(|(index, _)| matches!(&tokens[*index], Tok::Str(value) if value.starts_with("s3://")))
    {
        return ignored;
    }
    // Count names once, including references in f-strings and getattr.
    let mut uses = HashMap::new();
    let mut depth = 0usize;
    let mut top_level = HashSet::new();
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Tok::Ident(name) => *uses.entry(name.as_str()).or_insert(0usize) += 1,
            Tok::Str(content) => {
                if depth == 0 && content.starts_with("s3://") {
                    top_level.insert(index);
                }
                for name in content.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    *uses.entry(name).or_default() += 1;
                }
            }
            Tok::Punct(b'(' | b'[' | b'{') => depth += 1,
            Tok::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
            Tok::Punct(_) => {}
        }
    }
    let downloads = s3_download_sources(tokens);
    for (index, span) in spans {
        if top_level.contains(index)
            && remote_s3_literal(text, tokens, *index, span, &uses, &downloads)
        {
            ignored.insert(*index);
        }
    }
    ignored
}

// Match a literal argv prefix, not an arbitrary string mentioning aws.
// The destination and every other argument still go through the path scan.
fn s3_download_sources(tokens: &[Tok]) -> HashSet<&str> {
    use Tok::{Ident, Punct, Str};
    let mut sources = HashSet::new();
    let non_files: HashSet<_> = tokens
        .windows(3)
        .filter_map(|w| match w {
            [Ident(name), Punct(b'='), Str(value)] if !egress::local_download_target(value) => {
                Some(name.as_str())
            }
            _ => None,
        })
        .collect();
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token, Ident(name) if name == "run") {
            continue;
        }
        let (args, close) = match &tokens[index + 1..] {
            [Punct(b'('), Punct(b'['), args @ ..]
                if index >= 2
                    && matches!(&tokens[index - 2..index], [Ident(module), Punct(b'.')] if module == "subprocess") =>
            {
                (args, b']')
            }
            [Punct(b'('), args @ ..] if index == 0 || tokens[index - 1] != Punct(b'.') => {
                (args, b')')
            }
            _ => continue,
        };
        let [Str(aws), Punct(b','), rest @ ..] = args else {
            continue;
        };
        if aws != "aws" {
            continue;
        }
        // Preserve positions in the original argv. A computed expression,
        // keyword argument or unpacked sequence leaves its role ambiguous.
        let mut words = Vec::new();
        let mut rest = rest;
        while let [word @ (Str(_) | Ident(_)), Punct(separator), tail @ ..] = rest {
            words.push(word);
            if *separator == close {
                break;
            }
            if *separator != b',' {
                break;
            }
            rest = tail;
        }
        if !matches!(rest.get(1), Some(Punct(end)) if *end == close) {
            continue;
        }
        let literals = words.iter().map(|word| match word {
            Str(value) => Some(value.as_str()),
            _ => None,
        });
        let Some((source, target)) = egress::aws_download_operands(literals) else {
            continue;
        };
        let Ident(source) = words[source] else {
            continue;
        };
        let target = words[target];
        let local = match target {
            Str(path) => egress::local_download_target(path),
            Ident(name) => name != source && !non_files.contains(name.as_str()),
            _ => false,
        };
        if local {
            sources.insert(source.as_str());
        }
    }
    sources
}

fn remote_s3_literal(
    text: &str,
    tokens: &[Tok],
    index: usize,
    span: &std::ops::Range<usize>,
    uses: &HashMap<&str, usize>,
    downloads: &HashSet<&str>,
) -> bool {
    if index < 2 {
        return false;
    }
    let [Tok::Ident(name), Tok::Punct(b'='), Tok::Str(value)] = &tokens[index - 2..=index] else {
        return false;
    };
    if !egress::s3_object_uri(value) {
        return false;
    }
    let literal = &text[span.clone()];
    let prefix = text[..span.start].rsplit('\n').next().unwrap_or_default();
    let suffix = text[span.end..].lines().next().unwrap_or_default().trim();
    if !matches!(literal.as_bytes().first(), Some(b'\'' | b'"'))
        || literal.get(1..literal.len() - 1) != Some(value)
        || text[..span.start]
            .lines()
            .rev()
            .nth(1)
            .is_some_and(|line| line.ends_with('\\'))
    {
        return false;
    }
    let plain_assignment = |left: &str| {
        left.strip_prefix(name)
            .is_some_and(|tail| tail.trim() == "=")
    };
    match uses.get(name.as_str()) {
        Some(1) => plain_assignment(prefix) && suffix.is_empty(),
        Some(2) if downloads.contains(name.as_str()) && plain_assignment(prefix.trim_start()) => {
            suffix.is_empty()
                || suffix.strip_prefix('%').is_some_and(|format| {
                    let format = format.trim();
                    let fields = format
                        .strip_prefix('(')
                        .and_then(|s| s.strip_suffix(')'))
                        .unwrap_or(format);
                    let fields = fields.split(',').map(str::trim);
                    let count = value.matches("%s").count();
                    count > 0
                        && fields.clone().count() == count
                        && fields.into_iter().all(|field| {
                            field.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && field
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        })
                })
        }
        _ => false,
    }
}

// Recognize a single remote directory default in an SSM script. Keep this
// narrow: an option name alone says nothing about how the program uses it.
// Other occurrences of the same path are still checked independently.
fn remote_directory_default(tokens: &[Tok]) -> Option<usize> {
    use Tok::{Ident, Punct, Str};
    let is_ssm = tokens.windows(2).any(|w| matches!(w,
        [Ident(send), Punct(b'(')] if send == "send_command"))
        && tokens.windows(3).any(|w| matches!(w,
            [Ident(key), Punct(b'='), Str(value)] if key == "DocumentName" && value == "AWS-RunShellScript"));
    if !is_ssm {
        return None;
    }
    let (name, field) = tokens.windows(8).find_map(|window| {
        let [
            Ident(add),
            Punct(b'('),
            Str(option),
            Punct(b','),
            Ident(default),
            Punct(b'='),
            Ident(constant),
            Punct(b')'),
        ] = window
        else {
            return None;
        };
        (add == "add_argument" && default == "default" && option.starts_with("--remote-"))
            .then(|| (constant, option[2..].replace('-', "_")))
    })?;
    let uses = |target: &str| {
        tokens
            .iter()
            .filter(|t| matches!(t, Ident(s) if s == target))
            .count()
    };
    if uses(name) != 2
        || uses(&field) != 4
        || tokens
            .iter()
            .any(|t| matches!(t, Str(s) if s.contains(name) || s.contains(&field)))
    {
        return None;
    }
    let passed = tokens.windows(5).any(|w| matches!(w,
        [Ident(key), Punct(b'='), Ident(_), Punct(b'.'), Ident(attr)] if key == &field && attr == &field));
    let quoted = tokens.windows(6).any(|w| {
        matches!(w,
        [Ident(module), Punct(b'.'), Ident(quote), Punct(b'('), Ident(arg), Punct(b')')]
        if module == "shlex" && quote == "quote" && arg == &field)
    });
    if !passed || !quoted {
        return None;
    }
    tokens.windows(3).position(|w| matches!(w,
        [Ident(binding), Punct(b'='), Str(value)] if binding == name
            && value.starts_with('/') && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-".contains(&b))))
        .map(|start| start + 2)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Tok {
    Str(String),
    Ident(String),
    Punct(u8),
}

/// The strings, names and punctuation of a script, without comments. It knows
/// enough of each language to find where a string ends (a string stops at the
/// end of its line, so a stray quote cannot swallow the file) and nothing more.
#[cfg(test)]
fn lex(kind: InterpreterKind, text: &str) -> Vec<Tok> {
    lex_with_spans(kind, text, &mut Vec::new())
}

fn lex_with_spans(
    kind: InterpreterKind,
    text: &str,
    spans: &mut Vec<(usize, std::ops::Range<usize>)>,
) -> Vec<Tok> {
    let bytes = text.as_bytes();
    let slash_comments = kind == InterpreterKind::Node;
    let python = matches!(kind, InterpreterKind::Python);
    let mut tokens = Vec::new();
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];

        if byte.is_ascii_whitespace() {
            index += 1;
        } else if (byte == b'#' && !slash_comments)
            || (slash_comments && byte == b'/' && bytes.get(index + 1) == Some(&b'/'))
        {
            index = line_end(bytes, index);
        } else if slash_comments && byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index = block_comment_end(bytes, index + 2);
        } else if matches!(byte, b'\'' | b'"' | b'`') {
            match string_at(bytes, index, python) {
                Some((content, next)) => {
                    if python && content.contains('/') {
                        spans.push((tokens.len(), index..next));
                    }
                    tokens.push(Tok::Str(content));
                    index = next;
                }
                None => {
                    tokens.push(Tok::Punct(byte));
                    index += 1;
                }
            }
        } else if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'_' | b'$'))
            {
                index += 1;
            }
            tokens.push(Tok::Ident(
                String::from_utf8_lossy(&bytes[start..index]).into_owned(),
            ));
        } else {
            tokens.push(Tok::Punct(byte));
            index += 1;
        }
    }

    tokens
}

fn line_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index] != b'\n' {
        index += 1;
    }
    index
}

fn block_comment_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
            return index + 2;
        }
        index += 1;
    }
    bytes.len()
}

/// The string that starts at `start`, and where it ends. A string with no end
/// on its line is no string (a backtick string may run on, as may a Python
/// triple-quoted one).
fn string_at(bytes: &[u8], start: usize, triple_quotes: bool) -> Option<(String, usize)> {
    let quote = bytes[start];
    let triple = triple_quotes
        && quote != b'`'
        && bytes.get(start + 1) == Some(&quote)
        && bytes.get(start + 2) == Some(&quote);
    let mut index = start + if triple { 3 } else { 1 };
    let mut content = Vec::new();
    let mut overflow = false;
    let mut push = |byte: u8, content: &mut Vec<u8>| {
        if content.len() < MAX_TOKEN {
            content.push(byte);
        } else {
            overflow = true;
        }
    };

    while index < bytes.len() {
        let byte = bytes[index];

        if triple {
            if byte == quote
                && bytes.get(index + 1) == Some(&quote)
                && bytes.get(index + 2) == Some(&quote)
            {
                index += 3;
                return Some((finish(content, overflow), index));
            }
            push(byte, &mut content);
            index += 1;
            continue;
        }

        if byte == b'\\' {
            match bytes.get(index + 1) {
                Some(&next) if next == quote || next == b'\\' => push(next, &mut content),
                Some(&next) => {
                    push(b'\\', &mut content);
                    push(next, &mut content);
                }
                None => {}
            }
            index += 2;
            continue;
        }
        if byte == quote {
            return Some((finish(content, overflow), index + 1));
        }
        if byte == b'\n' && quote != b'`' {
            return None;
        }
        push(byte, &mut content);
        index += 1;
    }

    None
}

fn finish(content: Vec<u8>, overflow: bool) -> String {
    if overflow {
        String::new()
    } else {
        String::from_utf8_lossy(&content).into_owned()
    }
}

/// The deepest call inside a call that is followed, the most arguments of one
/// call, the most terms of one expression and the most tokens skipped over in
/// an argument veil cannot work out: bounds on the work done at each token, so
/// that a file of `join(` repeated cannot make reading it take quadratic time.
const MAX_NESTING: usize = 8;
const MAX_ARGUMENTS: usize = 64;
const MAX_TERMS: usize = 64;
const MAX_SKIP: usize = 64;

/// What an expression comes to, and where it ends.
struct Folded {
    value: String,
    next: usize,
    /// Put together from more than one piece: a join, a concatenation.
    composite: bool,
    /// Every piece was worked out. A call with a variable among its arguments
    /// gives the pieces that were (its value is still worth naming) but is not
    /// what a name assigned from it stands for.
    complete: bool,
}

/// Works out the paths a script builds from literals and from names it assigns
/// a literal (or something built from literals) once.
struct Folder<'a> {
    tokens: &'a [Tok],
    constants: HashMap<String, String>,
}

impl<'a> Folder<'a> {
    fn new(tokens: &'a [Tok]) -> Self {
        let mut folder = Self {
            tokens,
            constants: HashMap::new(),
        };

        // A name can be assigned something built from a name assigned before
        // it, so look three times.
        for _ in 0..3 {
            let mut assigned: Vec<(String, String)> = Vec::new();

            for index in 0..tokens.len() {
                if let Some((name, value_start)) = folder.assignment(index)
                    && let Some(folded) = folder.expr(value_start, 0)
                    && folded.complete
                    && !folder.constants.contains_key(name)
                {
                    assigned.push((name.to_owned(), folded.value));
                }
            }
            if assigned.is_empty() {
                break;
            }
            folder.constants.extend(assigned);
        }

        folder
    }

    /// `NAME = value`, `NAME: type = value`, `NAME <- value`: the name and
    /// where the value starts.
    fn assignment(&self, index: usize) -> Option<(&str, usize)> {
        let Tok::Ident(name) = self.tokens.get(index)? else {
            return None;
        };
        if let Some(Tok::Punct(
            b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'
            | b':',
        )) = index
            .checked_sub(1)
            .and_then(|before| self.tokens.get(before))
        {
            return None;
        }

        let punct = |offset: usize| match self.tokens.get(index + offset) {
            Some(Tok::Punct(byte)) => Some(*byte),
            _ => None,
        };
        let start = match (punct(1), punct(2)) {
            // `==` compares
            (Some(b'='), Some(b'=')) => return None,
            (Some(b'='), _) => index + 2,
            // `<-`
            (Some(b'<'), Some(b'-')) => index + 3,
            // `NAME: type = value`
            (Some(b':'), _)
                if matches!(self.tokens.get(index + 2), Some(Tok::Ident(_)))
                    && punct(3) == Some(b'=')
                    && punct(4) != Some(b'=') =>
            {
                index + 4
            }
            _ => return None,
        };

        Some((key(name), start))
    }

    /// Every path the script builds out of more than one piece, and every string
    /// with a name of the script's inside it.
    fn built(&self) -> Vec<String> {
        let mut built: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        for index in 0..self.tokens.len() {
            match &self.tokens[index] {
                Tok::Str(content) => {
                    if let Some(substituted) = self.substituted(content)
                        && seen.insert(substituted.clone())
                    {
                        built.push(substituted);
                    }
                    self.built_at(index, &mut built, &mut seen);
                }
                Tok::Ident(_) => self.built_at(index, &mut built, &mut seen),
                Tok::Punct(_) => {}
            }
        }

        built
    }

    fn built_at(&self, index: usize, built: &mut Vec<String>, seen: &mut HashSet<String>) {
        if let Some(folded) = self.expr(index, 0)
            && folded.composite
            && !folded.value.is_empty()
            && seen.insert(folded.value.clone())
        {
            built.push(folded.value);
        }
    }

    /// `a + b`, `a / b`, or a term.
    fn expr(&self, start: usize, nesting: usize) -> Option<Folded> {
        let mut folded = self.term(start, nesting)?;

        for _ in 0..MAX_TERMS {
            let slash = match self.tokens.get(folded.next) {
                Some(Tok::Punct(b'+')) => false,
                Some(Tok::Punct(b'/')) => true,
                _ => break,
            };
            let Some(right) = self.term(folded.next + 1, nesting) else {
                // `base + name`: what comes after the operator is not known
                folded.complete = false;
                break;
            };

            folded.value = if slash {
                join_two(&folded.value, &right.value)
            } else {
                folded.value + &right.value
            };
            folded.next = right.next;
            folded.composite = true;
            folded.complete &= right.complete;
        }

        Some(folded)
    }

    fn term(&self, index: usize, nesting: usize) -> Option<Folded> {
        match self.tokens.get(index)? {
            Tok::Str(content) => Some(Folded {
                value: self.substituted(content).unwrap_or_else(|| content.clone()),
                next: index + 1,
                composite: false,
                complete: true,
            }),
            Tok::Ident(name) => {
                if nesting < MAX_NESTING
                    && let Some(call) = self.call(index, nesting + 1)
                {
                    return Some(call);
                }
                self.constants.get(key(name)).map(|value| Folded {
                    value: value.clone(),
                    next: index + 1,
                    composite: false,
                    complete: true,
                })
            }
            Tok::Punct(_) => None,
        }
    }

    /// `os.path.join("a", b)`, `Path("a", "b") / "c"`, `File.join(...)`,
    /// `file.path(...)`: the pieces of the call that veil can work out, joined.
    /// A piece it cannot work out (a variable that is not a literal, the
    /// directory of the script) is left out.
    fn call(&self, start: usize, nesting: usize) -> Option<Folded> {
        let mut names: Vec<&str> = Vec::new();
        let mut last = start;

        loop {
            let Tok::Ident(name) = self.tokens.get(last)? else {
                return None;
            };
            names.push(name);
            if self.tokens.get(last + 1) == Some(&Tok::Punct(b'.'))
                && matches!(self.tokens.get(last + 2), Some(Tok::Ident(_)))
            {
                last += 2;
            } else {
                break;
            }
        }
        if self.tokens.get(last + 1) != Some(&Tok::Punct(b'(')) || !builds_paths(&names) {
            return None;
        }

        let mut pieces: Vec<String> = Vec::new();
        let mut complete = true;
        let mut index = last + 2;

        for _ in 0..MAX_ARGUMENTS {
            match self.expr(index, nesting) {
                Some(folded) => {
                    complete &= folded.complete;
                    pieces.push(folded.value);
                    index = folded.next;
                }
                None => {
                    complete = false;
                    index = self.skip_argument(index);
                }
            }
            match self.tokens.get(index) {
                Some(Tok::Punct(b',')) => index += 1,
                Some(Tok::Punct(b')')) => {
                    index += 1;
                    break;
                }
                // not a call veil follows to its end
                _ => {
                    complete = false;
                    break;
                }
            }
        }
        if pieces.is_empty() {
            return None;
        }

        let mut value = pieces
            .iter()
            .fold(String::new(), |joined, piece| join_two(&joined, piece));

        // `Path("data") / "clients" / "a.csv"`
        for _ in 0..MAX_TERMS {
            if self.tokens.get(index) != Some(&Tok::Punct(b'/')) {
                break;
            }
            let Some(right) = self.term(index + 1, nesting) else {
                complete = false;
                break;
            };
            value = join_two(&value, &right.value);
            index = right.next;
            complete &= right.complete;
        }

        Some(Folded {
            value,
            next: index,
            composite: true,
            complete,
        })
    }

    /// The end of an argument veil cannot work out: the next `,` or `)` that is
    /// not inside brackets of its own. An argument longer than [`MAX_SKIP`]
    /// tokens ends where veil stops looking, which is neither of those: the call
    /// is then not one veil follows to its end.
    fn skip_argument(&self, start: usize) -> usize {
        let mut depth = 0usize;
        let mut index = start;

        while let Some(token) = self.tokens.get(index) {
            if index - start >= MAX_SKIP {
                return index;
            }
            match token {
                Tok::Punct(b'(' | b'[' | b'{') => depth += 1,
                Tok::Punct(b')' | b']' | b'}') => {
                    if depth == 0 {
                        return index;
                    }
                    depth -= 1;
                }
                Tok::Punct(b',') if depth == 0 => return index,
                _ => {}
            }
            index += 1;
        }

        index
    }

    /// A string with a name of the script's inside it (`f"{BASE}/a.csv"`,
    /// `` `${BASE}/a.csv` ``, `"#{BASE}/a.csv"`), with the value put in.
    fn substituted(&self, text: &str) -> Option<String> {
        if !text.contains('{') {
            return None;
        }

        let mut result = String::new();
        let mut rest = text;
        let mut changed = false;

        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else {
                break;
            };
            let name = &after[..close];
            let value = if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                None
            } else {
                self.constants.get(key(name))
            };

            match value {
                Some(value) => {
                    let head = &rest[..open];
                    result.push_str(head.strip_suffix(['$', '#']).unwrap_or(head));
                    result.push_str(value);
                    changed = true;
                }
                None => result.push_str(&rest[..open + close + 2]),
            }
            rest = &after[close + 1..];
        }
        result.push_str(rest);

        changed.then_some(result)
    }
}

/// A name without the sigil a language puts in front of it.
fn key(name: &str) -> &str {
    name.trim_start_matches('$')
}

/// The calls that join path pieces: Python's `os.path.join`, `Path(...)` and
/// `.joinpath`, Node's `path.join` and `path.resolve`, Ruby's `File.join`, R's
/// `file.path`, Java's `Paths.get`.
fn builds_paths(names: &[&str]) -> bool {
    let Some((last, before)) = names.split_last() else {
        return false;
    };

    match *last {
        "join" | "joinpath" | "Path" | "PurePath" | "PurePosixPath" | "resolve" => true,
        "get" => before.last() == Some(&"Paths"),
        "path" => before.last() == Some(&"file"),
        _ => false,
    }
}

/// `join("a/", "b")` and `join("a", "b")` are `a/b`; an absolute piece starts
/// again, as it does in `os.path.join`.
fn join_two(left: &str, right: &str) -> String {
    if left.is_empty() || right.starts_with('/') {
        right.to_owned()
    } else if right.is_empty() {
        left.to_owned()
    } else if left.ends_with('/') {
        format!("{left}{right}")
    } else {
        format!("{left}/{right}")
    }
}

#[cfg(test)]
mod tests {
    use crate::extract::decompose_in;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn argv(command: &str) -> Vec<String> {
        command.split_whitespace().map(str::to_owned).collect()
    }

    /// The interpreter a file on disk names on its first line.
    fn shebang_kind(path: &Path) -> Option<InterpreterKind> {
        shebang_kind_in(path, &Written::default())
    }

    /// The script file named, or `None` when the code is not in a named file.
    fn operand(kind: InterpreterKind, name: &str, command: &str) -> Option<String> {
        match script_operand(kind, name, &argv(command)) {
            Operand::File(file) => Some(file.to_owned()),
            Operand::Inline | Operand::Stdin => None,
        }
    }

    fn texts(kind: InterpreterKind, script: &str) -> Vec<String> {
        words(kind, script)
            .into_iter()
            .map(|word| word.text)
            .collect()
    }

    fn built(script: &str) -> Vec<String> {
        let tokens = lex(InterpreterKind::Python, script);
        Folder::new(&tokens).built()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-script-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir should be created");
        fs::canonicalize(&dir).expect("temp dir should canonicalize")
    }

    #[test]
    fn the_script_is_the_first_word_that_is_not_an_option_or_its_value() {
        use InterpreterKind::*;

        assert_eq!(
            operand(Python, "python3", "read.py"),
            Some("read.py".into())
        );
        assert_eq!(
            operand(Python, "python3", "-W ignore -u read.py data.csv"),
            Some("read.py".into())
        );
        assert_eq!(
            operand(Python, "python3", "-Wignore -B read.py"),
            Some("read.py".into())
        );
        assert_eq!(
            operand(Python, "python3", "-- read.py"),
            Some("read.py".into())
        );
        assert_eq!(
            operand(Node, "node", "--require ./hook.js --no-warnings run.js"),
            Some("run.js".into())
        );
        assert_eq!(
            operand(Ruby, "ruby", "-I lib -w run.rb"),
            Some("run.rb".into())
        );
        assert_eq!(
            operand(Perl, "perl", "-I lib -w run.pl"),
            Some("run.pl".into())
        );
        assert_eq!(
            operand(R, "Rscript", "--vanilla run.R"),
            Some("run.R".into())
        );
        assert_eq!(
            operand(Shell, "bash", "-e -o pipefail run.sh x"),
            Some("run.sh".into())
        );
    }

    #[test]
    fn code_that_is_not_in_a_file_names_no_script() {
        use InterpreterKind::*;

        assert_eq!(operand(Python, "python3", "-c print(1) read.py"), None);
        assert_eq!(operand(Python, "python3", "-cprint(1)"), None);
        assert_eq!(operand(Python, "python3", "-m http.server"), None);
        assert_eq!(operand(Python, "python3", "-"), None);
        assert_eq!(operand(Node, "node", "-e code run.js"), None);
        assert_eq!(operand(Node, "node", "--eval code"), None);
        assert_eq!(operand(Ruby, "ruby", "-e code"), None);
        assert_eq!(operand(Perl, "perl", "-e code"), None);
        assert_eq!(operand(R, "Rscript", "-e code"), None);
        assert_eq!(operand(Shell, "bash", "-c code run.sh"), None);
        assert_eq!(operand(Shell, "bash", "-s"), None);
    }

    #[test]
    fn code_on_standard_input_is_told_apart_from_code_in_the_command() {
        let kind =
            |kind, name: &str, command: &str| match script_operand(kind, name, &argv(command)) {
                Operand::File(file) => format!("file {file}"),
                Operand::Inline => "inline".to_owned(),
                Operand::Stdin => "stdin".to_owned(),
            };

        assert_eq!(kind(InterpreterKind::Python, "python3", ""), "stdin");
        assert_eq!(kind(InterpreterKind::Python, "python3", "-u"), "stdin");
        assert_eq!(kind(InterpreterKind::Python, "python3", "-"), "stdin");
        assert_eq!(kind(InterpreterKind::Shell, "bash", "-s"), "stdin");
        assert_eq!(kind(InterpreterKind::Shell, "bash", "-e"), "stdin");
        assert_eq!(kind(InterpreterKind::Python, "python3", "-c x"), "inline");
        assert_eq!(
            kind(InterpreterKind::Python, "python3", "read.py"),
            "file read.py"
        );
    }

    #[test]
    fn a_script_that_cannot_be_named_is_not_read() {
        use InterpreterKind::*;

        assert_eq!(operand(Python, "python3", "$script"), None);
        assert_eq!(operand(Python, "python3", "scripts/*.py"), None);
        assert_eq!(operand(Python, "python3", "-W"), None);
    }

    #[test]
    fn bun_and_deno_run_their_script_after_a_subcommand() {
        use InterpreterKind::*;

        assert_eq!(operand(Node, "bun", "run x.ts"), Some("x.ts".into()));
        assert_eq!(operand(Node, "bun", "x.ts"), Some("x.ts".into()));
        assert_eq!(operand(Node, "bun", "-e code"), None);
        assert_eq!(
            operand(Node, "deno", "run --allow-read --config c.json x.ts"),
            Some("x.ts".into())
        );
        assert_eq!(operand(Node, "deno", "eval code"), None);
        assert_eq!(operand(Node, "deno", "task start"), None);
    }

    #[test]
    fn versioned_interpreters_are_the_interpreter() {
        assert_eq!(
            interpreter_kind("python3.12"),
            Some(InterpreterKind::Python)
        );
        assert_eq!(interpreter_kind("python3"), Some(InterpreterKind::Python));
        assert_eq!(interpreter_kind("ruby3.2"), Some(InterpreterKind::Ruby));
        assert_eq!(interpreter_kind("perl5.38.0"), Some(InterpreterKind::Perl));
        assert_eq!(interpreter_kind("Rscript"), Some(InterpreterKind::R));
        assert_eq!(interpreter_kind("bun"), Some(InterpreterKind::Node));
        assert_eq!(interpreter_kind("pythonista"), None);
        assert_eq!(interpreter_kind("perlbrew"), None);
        assert_eq!(interpreter_kind("python3-config"), None);
    }

    #[test]
    fn a_first_line_names_the_interpreter_of_a_file_run_by_name() {
        let dir = temp_dir("shebang");
        let write = |name: &str, text: &str| {
            let path = dir.join(name);
            fs::write(&path, text).expect("script should be written");
            path
        };

        assert_eq!(
            shebang_kind(&write("a", "#!/usr/bin/env python3\nprint(1)\n")),
            Some(InterpreterKind::Python)
        );
        assert_eq!(
            shebang_kind(&write("b", "#!/usr/bin/env -S node --no-warnings\n")),
            Some(InterpreterKind::Node)
        );
        assert_eq!(
            shebang_kind(&write("c", "#!/usr/bin/env FOO=1 ruby\n")),
            Some(InterpreterKind::Ruby)
        );
        assert_eq!(
            shebang_kind(&write("d", "#!/bin/bash -e\necho hi\n")),
            Some(InterpreterKind::Shell)
        );
        assert_eq!(shebang_kind(&write("e", "#!/usr/bin/awk -f\n")), None);
        assert_eq!(shebang_kind(&write("f", "print(1)\n")), None);
        assert_eq!(shebang_kind(&dir), None);
        assert_eq!(shebang_kind(&dir.join("missing")), None);

        // sed is no interpreter veil reads as code, but a sed script file is
        // read as sed (bd-xu0), so the program the line names is what is asked
        assert_eq!(
            shebang_program(&write("g", "#!/usr/bin/sed -f\nr .env\n")).as_deref(),
            Some("sed")
        );
        assert_eq!(
            shebang_program(&write("h", "#!/usr/bin/env -S sed -nf\n")).as_deref(),
            Some("sed")
        );
        assert_eq!(shebang_kind(&write("i", "#!/usr/bin/sed -f\n")), None);
        assert_eq!(shebang_program(&write("j", "r .env\n")), None);
    }

    #[test]
    fn paths_built_from_literals_are_worked_out() {
        let python = |script: &str| built(script);

        assert!(
            python(r#"p = os.path.join("data", "clients", "a.csv")"#)
                .contains(&"data/clients/a.csv".to_owned())
        );
        assert!(
            python(
                r#"BASE = "data/clients"
f = os.path.join(BASE, "a.csv")"#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
        assert!(
            python(r#"p = Path("data") / "clients" / "a.csv""#)
                .contains(&"data/clients/a.csv".to_owned())
        );
        assert!(
            python(r#"p = Path("data", "clients", "a.csv")"#)
                .contains(&"data/clients/a.csv".to_owned())
        );
        assert!(
            python(
                r#"BASE = "data/clients/"
p = BASE + "a.csv""#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
        assert!(
            python(
                r#"BASE = "data/clients"
p = f"{BASE}/a.csv""#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
        // a name built from a name that was built
        assert!(
            python(
                r#"A = "data"
B = os.path.join(A, "clients")
p = os.path.join(B, "a.csv")"#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
        // an annotated assignment
        assert!(
            python(
                r#"BASE: str = "data/clients"
p = os.path.join(BASE, "a.csv")"#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
    }

    #[test]
    fn what_cannot_be_worked_out_is_left_out_not_guessed() {
        // the script's own directory is unknown: the pieces after it are kept
        let node = lex(
            InterpreterKind::Node,
            r#"path.join(__dirname, "data", "clients", "a.csv")"#,
        );
        assert!(
            Folder::new(&node)
                .built()
                .contains(&"data/clients/a.csv".to_owned())
        );

        let python = |script: &str| built(script);
        assert!(
            python(r#"p = os.path.join(base_dir, "data", user_id)"#).contains(&"data".to_owned())
                || python(r#"p = os.path.join(base_dir, "data", user_id)"#).is_empty()
        );
        // `==` compares; it does not assign
        assert!(
            !python(
                r#"if mode == "data/clients":
    p = os.path.join(mode, "a.csv")"#
            )
            .contains(&"data/clients/a.csv".to_owned())
        );
        // an absolute piece starts again
        assert!(
            python(r#"p = os.path.join("tmp", "/data/clients", "a.csv")"#)
                .contains(&"/data/clients/a.csv".to_owned())
        );
        // a call that is not a path join builds nothing
        assert!(python(r#"p = str("data", "clients")"#).is_empty());
    }

    #[test]
    fn the_other_languages_build_paths_their_own_way() {
        let node = lex(
            InterpreterKind::Node,
            "const b = 'data';\nconst p = path.join(b, 'clients', 'a.csv');\nconst t = `${b}/clients/a.csv`;",
        );
        let built = Folder::new(&node).built();
        assert!(
            built.contains(&"data/clients/a.csv".to_owned()),
            "{built:?}"
        );

        let ruby = lex(
            InterpreterKind::Ruby,
            "base = 'data'\np = File.join(base, 'clients', 'a.csv')\nq = \"#{base}/clients/a.csv\"",
        );
        let built = Folder::new(&ruby).built();
        assert!(
            built.contains(&"data/clients/a.csv".to_owned()),
            "{built:?}"
        );

        let r = lex(
            InterpreterKind::R,
            "base <- 'data'\np <- file.path(base, 'clients', 'a.csv')",
        );
        let built = Folder::new(&r).built();
        assert!(
            built.contains(&"data/clients/a.csv".to_owned()),
            "{built:?}"
        );
    }

    #[test]
    fn a_file_built_to_make_the_builder_slow_is_still_read_in_linear_time() {
        // Without a bound on the work at each token, `join(` repeated makes
        // every token scan the rest of the file.
        let nested = "os.path.join(".repeat(20_000);
        let unclosed = format!("{nested}\nx = open('data/clients/a.csv')\n");
        let commas = format!("os.path.join({})\n", "a, ".repeat(40_000));
        let brackets = format!("p = join({}", "[".repeat(40_000));

        let started = std::time::Instant::now();
        for script in [&unclosed, &commas, &brackets] {
            let words = texts(InterpreterKind::Python, script);
            let tokens = lex(InterpreterKind::Python, script);
            let built = Folder::new(&tokens).built();
            assert!(built.len() < 1000, "{}", built.len());
            // the literal after all that is still a word
            if script == &unclosed {
                assert!(words.contains(&"data/clients/a.csv".to_owned()));
            }
        }
        assert!(
            started.elapsed().as_secs() < 20,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_comment_is_not_code_for_the_builder_but_its_paths_are_still_words() {
        let tokens = lex(
            InterpreterKind::Python,
            "# p = os.path.join('data', 'clients', 'a.csv')\nx = 1\n",
        );
        assert!(Folder::new(&tokens).built().is_empty());

        // the plain text of a comment is judged like any other word
        let words = texts(
            InterpreterKind::Python,
            "# reads data/clients/a.csv\nx = 1\n",
        );
        assert!(
            words.contains(&"data/clients/a.csv".to_owned()),
            "{words:?}"
        );

        let node = lex(
            InterpreterKind::Node,
            "// p = path.join('data', 'clients')\n/* path.join('a', 'b') */\n",
        );
        assert!(Folder::new(&node).built().is_empty());
    }

    #[test]
    fn words_that_could_name_a_path_are_found_wherever_they_are() {
        let words = texts(
            InterpreterKind::Python,
            "import os\nx = open('data/clients/a.csv')\ny = ['data/b.csv', \"c.json\"]\nprint(f'{x}')\n",
        );

        assert!(
            words.contains(&"data/clients/a.csv".to_owned()),
            "{words:?}"
        );
        assert!(words.contains(&"data/b.csv".to_owned()), "{words:?}");
        assert!(words.contains(&"c.json".to_owned()), "{words:?}");
        // no slash and no extension: not a path word unless it is a quoted name
        assert!(!words.contains(&"import".to_owned()), "{words:?}");
        assert!(!words.contains(&"print".to_owned()), "{words:?}");
    }

    #[test]
    fn a_quoted_name_and_a_dotfile_are_path_words_but_a_number_or_a_sentence_is_not() {
        let words = texts(
            InterpreterKind::Python,
            "a = open('credentials')\nb = '.env'\nc = 'hello world'\nd = '42'\ne = 'utf-8'\n",
        );

        assert!(words.contains(&"credentials".to_owned()), "{words:?}");
        assert!(words.contains(&".env".to_owned()), "{words:?}");
        assert!(!words.contains(&"hello world".to_owned()), "{words:?}");
        assert!(!words.contains(&"42".to_owned()), "{words:?}");
    }

    #[test]
    fn a_quoted_path_with_spaces_is_one_word() {
        let words = texts(InterpreterKind::Python, "x = open('data/q3 clients.csv')\n");

        assert!(
            words.contains(&"data/q3 clients.csv".to_owned()),
            "{words:?}"
        );
    }

    #[test]
    fn a_word_with_a_variable_in_it_is_not_a_path() {
        let words = texts(InterpreterKind::Python, "x = '$HOME/data/a.csv'\n");

        assert!(words.is_empty(), "{words:?}");
    }

    #[test]
    fn a_stray_quote_does_not_swallow_the_rest_of_the_file() {
        // the apostrophe in the comment opens a string that never ends on its line
        let words = texts(
            InterpreterKind::Python,
            "# it's here\nx = open('data/clients/a.csv')\n",
        );

        assert!(
            words.contains(&"data/clients/a.csv".to_owned()),
            "{words:?}"
        );
    }

    #[test]
    fn padding_does_not_push_a_word_past_the_budget() {
        let dir = temp_dir("padding");
        let mut script = String::new();
        for index in 0..2000 {
            script.push_str(&format!("x{index} = 'decoy/{index}.txt'\n"));
        }
        script.push_str("y = open('data/clients/a.csv')\n");

        let paths = path_words(InterpreterKind::Python, &script, &[], &dir);
        let wanted = dir.join("data/clients/a.csv");

        assert!(
            paths.iter().any(|found| found.path == wanted),
            "the last word is still named"
        );
        assert!(
            paths.iter().filter(|found| found.resolved).count() <= FILESYSTEM_BUDGET,
            "only the budget is checked against the filesystem"
        );
    }

    #[test]
    fn a_script_larger_than_the_limit_is_not_read_and_says_why() {
        let dir = temp_dir("large");
        let big = dir.join("big.py");
        fs::write(&big, "x = 1\n".repeat((SCRIPT_LIMIT as usize / 6) + 10)).expect("big script");
        let small = dir.join("small.py");
        fs::write(&small, "x = 1\n").expect("small script");

        let mut scripts = Scripts::default();
        let read = read_script(&big, InterpreterKind::Python, 0, &mut scripts);
        assert!(
            read.unread
                .iter()
                .any(|(why, author)| why.contains("bytes") && *author == Author::File),
            "a script over the limit is not read, and says why: {read:?}"
        );
        assert!(read.text.is_none());
        assert!(only_text(&read_script(
            &small,
            InterpreterKind::Python,
            0,
            &mut scripts
        )));
        for (path, kind) in [
            (dir.join("missing.py"), InterpreterKind::Python),
            (dir.clone(), InterpreterKind::Ruby),
        ] {
            let read = read_script(&path, kind, 0, &mut scripts);
            assert!(
                read.text.is_none() && read.unread.is_empty() && read.computed.is_none(),
                "{read:?}"
            );
        }
    }

    fn only_text(read: &Reading) -> bool {
        read.text.is_some() && read.unread.is_empty() && read.computed.is_none()
    }

    #[test]
    fn what_a_command_writes_is_read_beside_a_file_too_large_to_read() {
        let dir = temp_dir("large-written");
        let big = dir.join("big.sh");
        fs::write(&big, "true\n".repeat(SCRIPT_LIMIT as usize / 4)).expect("big script");

        let mut scripts = Scripts::default();
        let command = super::super::decompose_in("echo ls > big.sh", &ShellEnv::default());
        scripts.collect_writes(&command, &dir);
        let read = read_script(&big, InterpreterKind::Shell, 0, &mut scripts);

        assert_eq!(read.text, Some(("ls\n".to_owned(), Author::Typed)));
        assert_eq!(read.unread.len(), 1, "{read:?}");
    }

    #[test]
    fn a_python_directory_runs_its_main_module() {
        let dir = temp_dir("pkg");
        fs::create_dir_all(dir.join("pkg")).expect("package dir");
        fs::write(dir.join("pkg/__main__.py"), "x = open('a.csv')\n").expect("main module");

        let mut scripts = Scripts::default();
        let read = read_script(&dir.join("pkg"), InterpreterKind::Python, 0, &mut scripts);

        assert_eq!(read.path, dir.join("pkg/__main__.py"));
        assert!(only_text(&read));
    }

    #[test]
    fn scripts_that_run_scripts_are_followed_only_so_deep_and_so_many() {
        let dir = temp_dir("budget");
        let file = dir.join("s.py");
        fs::write(&file, "x = 1\n").expect("script");

        let read = |depth, scripts: &mut Scripts| {
            read_script(&file, InterpreterKind::Python, depth, scripts)
        };
        let unread = |read: &Reading| read.text.is_none() && read.unread.len() == 1;
        assert!(unread(&read(MAX_DEPTH, &mut Scripts::default())));

        let mut scripts = Scripts::default();
        for _ in 0..MAX_SCRIPTS {
            assert!(only_text(&read(0, &mut scripts)));
        }
        assert!(unread(&read(0, &mut scripts)));
    }

    #[test]
    fn a_shell_script_is_run_as_the_commands_it_holds_and_the_scripts_they_run() {
        let dir = temp_dir("shell");
        fs::write(dir.join("inner.py"), "x = open('data/clients/a.csv')\n").expect("inner");
        fs::write(
            dir.join("outer.sh"),
            "#!/bin/sh\nset -e\ncat data/b.csv\npython3 inner.py \"$1\"\n",
        )
        .expect("outer");

        let env = ShellEnv {
            cwd: Some(dir.clone()),
            home: None,
        };
        let simple = decompose_in("bash outer.sh x", &env);
        let mut out = Vec::new();
        let mut scripts = Scripts::default();
        for command in &simple {
            inspect(command, &dir, &env, 0, &mut scripts, &mut out);
        }

        let names: Vec<_> = out
            .iter()
            .map(|command| {
                (
                    command.argv.first().cloned().unwrap_or_default(),
                    command.script.as_ref().map(|source| source.name.clone()),
                )
            })
            .collect();
        assert!(out.iter().all(|command| command.origin == Origin::Script));
        assert!(
            names.contains(&("cat".to_owned(), Some("outer.sh".to_owned()))),
            "{names:?}"
        );
        assert!(
            names.contains(&("python3".to_owned(), Some("outer.sh".to_owned()))),
            "{names:?}"
        );
        // the script `outer.sh` runs is read too, and named as the script it is
        assert!(
            names.contains(&("python3".to_owned(), Some("inner.py".to_owned()))),
            "{names:?}"
        );
        let inner = out
            .iter()
            .find(|command| {
                command
                    .script
                    .as_ref()
                    .is_some_and(|source| source.name == "inner.py")
            })
            .expect("inner.py is read");
        // `open(...)` is a read veil recognises, so the file is a direct read and
        // not repeated among the words
        assert!(inner.candidates.contains(&dir.join("data/clients/a.csv")));
        assert!(
            !inner
                .argv_paths
                .iter()
                .any(|found| found.path == dir.join("data/clients/a.csv"))
        );
        // `$1` is a word veil cannot resolve; it is not an argument to judge
        assert!(out.iter().all(|command| command.unresolved.is_empty()));
    }

    #[test]
    fn an_unanalysable_shell_script_stays_opaque() {
        let dir = temp_dir("opaque");
        fs::write(
            dir.join("broken.sh"),
            "echo 'unterminated\ncat data/a.csv\n",
        )
        .expect("broken");

        let env = ShellEnv {
            cwd: Some(dir.clone()),
            home: None,
        };
        let simple = decompose_in("bash broken.sh", &env);
        let mut out = Vec::new();
        let mut scripts = Scripts::default();
        for command in &simple {
            inspect(command, &dir, &env, 0, &mut scripts, &mut out);
        }

        // the word before the open quote, then what veil cannot follow
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].argv, ["echo"]);
        assert!(out[1].opaque && out[1].in_file, "{out:?}");
        assert_eq!(out[1].origin, Origin::Script);
        assert_eq!(
            out[1].script.as_ref().map(|source| source.name.as_str()),
            Some("broken.sh")
        );
    }

    #[test]
    fn a_wrapper_hands_the_file_it_runs_to_the_interpreter_its_extension_names() {
        let dir = temp_dir("wrapper");
        fs::write(dir.join("read.py"), "x = open('data/clients/a.csv')\n").expect("script");
        fs::write(dir.join("read.ts"), "const t = 'data/clients/a.csv';\n").expect("script");
        fs::write(dir.join("notes.txt"), "data/clients/a.csv\n").expect("text");

        let env = ShellEnv {
            cwd: Some(dir.clone()),
            home: None,
        };
        let read = |command: &str| {
            let mut out = Vec::new();
            let mut scripts = Scripts::default();
            for found in &decompose_in(command, &env) {
                inspect(found, &dir, &env, 0, &mut scripts, &mut out);
            }
            out.iter()
                .filter_map(|command| command.script.as_ref().map(|source| source.name.clone()))
                .collect::<Vec<_>>()
        };

        assert_eq!(read("uv run read.py"), ["read.py"]);
        assert_eq!(read("deno run --allow-read read.ts"), ["read.ts"]);
        assert_eq!(read("env FOO=1 read.py"), ["read.py"]);
        // a file typed as the command, with no wrapper, is not run by an interpreter
        assert!(read("read.py").is_empty());
        // an extension that no interpreter claims
        assert!(read("uv run notes.txt").is_empty());
    }

    #[test]
    fn a_command_that_runs_no_script_adds_nothing() {
        let dir = temp_dir("none");
        let env = ShellEnv {
            cwd: Some(dir.clone()),
            home: None,
        };

        for command in [
            "ls -l",
            "cat x.csv",
            "python3 -c 'print(1)'",
            "python3 missing.py",
            "git status",
        ] {
            let simple = decompose_in(command, &env);
            let mut out = Vec::new();
            let mut scripts = Scripts::default();
            for found in &simple {
                inspect(found, &dir, &env, 0, &mut scripts, &mut out);
            }
            assert!(out.is_empty(), "{command}");
        }
    }
}
