//! Where what a command takes from a directory goes (bd-30b.6).
//!
//! A command that carries whole trees names everything beneath a directory it is
//! given. When it sends that away, or prints it, a protected file under the
//! directory is on its way out. When it copies, packs or builds here, nothing
//! of the file is shown: the command is logged. This module tells the two
//! apart. Whatever it does not recognise counts as leaving.

use super::command_name;
use super::decompose::{PROCESS_SUBSTITUTION, SUBSTITUTION};

/// Whether what `program` takes from a directory among `args` (the words it is
/// handed) stays on this machine and is not printed.
///
/// The name is taken at its word, even where the command changes what names run
/// (`DOCKER_BUILDKIT=1 docker build .` counts as doing so). For a program veil
/// does not know, a directory is only a name, so holding `cp` to more because it
/// may be another program would protect nothing.
pub(super) fn stays(program: &str, args: &[String]) -> bool {
    if args.iter().any(|arg| is_a_stream(arg)) {
        return false;
    }

    match command_name(program) {
        "cp" | "mv" | "ditto" | "install" | "zip" => true,
        "tar" => tar_stays(args),
        "gzip" | "bzip2" | "xz" => !has_flag(args, &['c']) && !has_long(args, &["--st", "--to"]),
        "unzip" => !has_flag(args, &['p', 'c']),
        "7z" | "7za" => !args.iter().any(|arg| arg.starts_with("-so")),
        "docker" | "podman" => is_image_build(args) && !build_is_printed(args),
        "rsync" => is_local_copy(args) || only_fetches(args, &[]),
        "scp" | "sftp" => only_fetches(args, &[]),
        "aws" => {
            args.first().is_some_and(|service| service == "s3")
                && only_fetches(&args[1..], &["cp", "sync", "mv"])
        }
        "gsutil" => only_fetches(args, &["cp", "rsync", "mv"]),
        "rclone" => only_fetches(args, &["copy", "copyto", "sync", "move", "moveto"]),
        _ => false,
    }
}

/// `-`, a device other than `/dev/null`, or a process substitution, alone or as
/// the value of an option: standard output, or a program that reads what is
/// written.
fn is_a_stream(arg: &str) -> bool {
    let value = arg.rsplit('=').next().unwrap_or(arg);
    [arg, value]
        .iter()
        .any(|text| *text == "-" || (text.starts_with("/dev/") && *text != "/dev/null"))
        || arg.contains(PROCESS_SUBSTITUTION)
}

/// Whether a cluster of short options has one of `letters`.
fn has_flag(args: &[String], letters: &[char]) -> bool {
    args.iter()
        .filter(|arg| !arg.starts_with("--"))
        .filter_map(|arg| arg.strip_prefix('-'))
        .any(|cluster| cluster.contains(letters))
}

/// Whether an option begins with one of `names`, so an abbreviation counts.
fn has_long(args: &[String], names: &[&str]) -> bool {
    args.iter()
        .any(|arg| names.iter().any(|name| arg.starts_with(name)))
}

/// `host:path`, `host::module`, `s3://bucket`: a colon ahead of any slash.
pub(super) fn is_remote(word: &str) -> bool {
    word.split('/').next().unwrap_or_default().contains(':')
}

/// The words of `args` that are not options. The value of an option is among
/// them, since which options take one is not known here: the callers answer
/// "leaves" for a word that fits nowhere.
fn operands(args: &[String]) -> Vec<&str> {
    args.iter()
        .map(String::as_str)
        .filter(|arg| !arg.starts_with('-'))
        .collect()
}

/// `rsync` with no remote operand, and none that may turn out to be one.
fn is_local_copy(args: &[String]) -> bool {
    operands(args)
        .iter()
        .all(|word| !is_remote(word) && !word.contains(['$', SUBSTITUTION]))
}

/// Whether every operand but the last is remote and the last is not: the
/// directory named is where a download is written. `verbs` are the subcommands
/// that transfer, for a program that has them.
fn only_fetches(args: &[String], verbs: &[&str]) -> bool {
    let words = operands(args);
    let words = match verbs {
        [] => words.as_slice(),
        _ if words.first().is_some_and(|verb| verbs.contains(verb)) => &words[1..],
        _ => return false,
    };

    words.split_last().is_some_and(|(target, sources)| {
        !sources.is_empty() && !is_remote(target) && sources.iter().all(|word| is_remote(word))
    })
}

/// Whether `tar` unpacks or lists, or packs into a file on this machine. With no
/// archive named it writes to standard output.
fn tar_stays(args: &[String]) -> bool {
    /// Short options whose value is the rest of the cluster or the next word.
    const VALUED: &str = "bCTXIKNVgHLF";
    const VALUED_LONG: &[&str] = &[
        "add-file",
        "blocking-factor",
        "directory",
        "exclude",
        "exclude-from",
        "exclude-ignore",
        "exclude-tag",
        "exclude-tag-all",
        "exclude-tag-under",
        "exclude-vcs-ignores",
        "files-from",
        "format",
        "group",
        "info-script",
        "label",
        "level",
        "listed-incremental",
        "mode",
        "mtime",
        "newer",
        "newer-mtime",
        "owner",
        "record-size",
        "sort",
        "starting-file",
        "strip-components",
        "suffix",
        "tape-length",
        "transform",
        "use-compress-program",
        "xform",
    ];

    let (mut packs, mut unpacks) = (false, false);
    let mut archive: Option<&str> = None;
    let mut mode = |letter: char| match letter {
        'c' | 'r' | 'u' | 'A' => packs = true,
        'x' | 't' | 'd' => unpacks = true,
        _ => {}
    };
    let mut index = 0;

    // `tar czf x.tgz .`: the first word needs no dash, and the values its
    // letters take follow it in order
    if let Some(letters) = args.first().filter(|first| !first.starts_with('-')) {
        let valued = letters.chars().filter(|c| VALUED.contains(*c)).count();
        if letters.contains('O') || (letters.contains('f') && valued > 0) {
            return false;
        }
        letters.chars().for_each(&mut mode);
        index = 1;
        if letters.contains('f') {
            archive = args.get(1).map(String::as_str);
            index = 2;
        }
    }

    while let Some(arg) = args.get(index) {
        index += 1;
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            match name {
                "file" => {
                    archive = value.or_else(|| {
                        index += 1;
                        args.get(index - 1).map(String::as_str)
                    });
                }
                "create" | "append" | "update" | "catenate" | "concatenate" => mode('c'),
                "extract" | "get" | "list" | "diff" | "compare" => mode('x'),
                // `--to-stdout`, `--to-command`
                _ if name.starts_with("to") => return false,
                _ if value.is_none() && VALUED_LONG.contains(&name) => index += 1,
                _ => {}
            }
            continue;
        }
        let Some(cluster) = arg.strip_prefix('-') else {
            continue;
        };
        for (at, letter) in cluster.char_indices() {
            if letter == 'O' {
                return false;
            }
            if letter == 'f' || VALUED.contains(letter) {
                let attached = &cluster[at + letter.len_utf8()..];
                let value = if attached.is_empty() {
                    index += 1;
                    args.get(index - 1).map(String::as_str)
                } else {
                    Some(attached)
                };
                if letter == 'f' {
                    archive = value;
                }
                break;
            }
            mode(letter);
        }
    }

    if packs {
        archive.is_some_and(|file| !is_a_stream(file) && !is_remote(file))
    } else {
        unpacks
    }
}

/// `docker build`, `docker image build`, `docker buildx build` and podman's.
fn is_image_build(args: &[String]) -> bool {
    /// Options ahead of the subcommand whose value is the next word.
    const VALUED: &[&str] = &[
        "--context",
        "-c",
        "--host",
        "-H",
        "--log-level",
        "-l",
        "--config",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
        "--builder",
        "--connection",
        "--url",
    ];
    let mut words = args.iter().map(String::as_str);

    while let Some(word) = words.next() {
        match word {
            "build" => return true,
            "buildx" | "image" | "builder" => {}
            _ if VALUED.contains(&word) => {
                words.next();
            }
            _ if word.starts_with('-') => {}
            _ => return false,
        }
    }
    false
}

/// Whether a build writes its result to standard output: `-o -`, `dest=-`, or a
/// `type=tar` with no file to go to.
fn build_is_printed(args: &[String]) -> bool {
    let mut args = args.iter().map(String::as_str);

    while let Some(arg) = args.next() {
        let value = match arg {
            "-o" | "--output" => args.next(),
            _ => arg
                .strip_prefix("--output=")
                .or_else(|| arg.strip_prefix("-o").filter(|_| !arg.starts_with("--"))),
        };
        let Some(value) = value else {
            continue;
        };
        let mut fields = value.trim_start_matches('=').split(',');
        let to_file = fields
            .clone()
            .any(|field| field.strip_prefix("dest=").is_some_and(|file| file != "-"));
        if fields.any(|field| {
            matches!(field, "-" | "dest=-")
                || (!to_file && matches!(field, "type=tar" | "type=oci"))
        }) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(line: &str) -> bool {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        stays(&words[0], &words[1..])
    }

    #[test]
    fn what_is_copied_packed_built_or_fetched_here_stays() {
        for line in [
            "cp -r . ../b",
            "/bin/cp -r . ../b",
            "mv . ../b",
            "zip -r ../b.zip .",
            "tar czf ../b.tgz .",
            "tar -czf ../b.tgz .",
            "tar -c -z -f ../b.tgz .",
            "tar cf ../b.tar --exclude x .",
            "tar --create --file ../b.tar .",
            "tar --create --file=../b.tar .",
            "tar -C src -cf../b.tar .",
            "tar cf /dev/null .",
            "tar xzf b.tgz -C .",
            "tar xz -C .",
            "tar tf b.tgz .",
            "gzip -r .",
            "unzip b.zip -d .",
            "7z a ../b.7z .",
            "docker build .",
            "docker build -t x --load .",
            "docker buildx build --platform linux/amd64 --push .",
            "docker --context x image build .",
            "docker build -o out .",
            "docker build --output type=tar,dest=x.tar .",
            "podman build .",
            "rsync -a ./ ../b",
            "rsync -a host:x/ ./",
            "scp -r host:x .",
            "aws s3 sync s3://b/x .",
            "aws s3 cp s3://b/x . --quiet",
            "gsutil -m cp -r gs://b/x .",
            "rclone copy r:x .",
        ] {
            assert!(judged(line), "{line}");
        }
    }

    #[test]
    fn what_is_sent_printed_or_not_recognised_leaves() {
        for line in [
            "cp -r . /dev/stdout",
            "zip -r - .",
            "tar cz .",
            "tar -cz .",
            "tar cf - .",
            "tar -cf - .",
            "tar -cf- .",
            "tar cfC - src .",
            "tar --create --file=- .",
            "tar --create .",
            "tar cf host:/b.tar .",
            "tar cf /dev/stdout .",
            "tar c --exclude -f x .",
            "tar xOf b.tar .",
            "tar xf b.tar --to-stdout .",
            "tar .",
            "gzip -rc .",
            "gzip -r --stdout .",
            "unzip -p b.zip -d .",
            "7z a -so x .",
            "docker build -o - .",
            "docker build --output=type=tar .",
            "docker build --output type=tar,dest=- .",
            "docker run -v .:/x image build",
            "docker cp . c:/x",
            "rsync -a ./ host:b",
            "rsync -a ./ rsync://host/b",
            "rsync -a ./ $DEST",
            "rsync -a host:x ./ host:y",
            "scp -r . host:",
            "scp -r . b",
            "aws s3 sync . s3://b",
            "aws s3 cp --exclude s3://x . s3://b",
            "aws s3api put-object --body .",
            "aws",
            "gsutil cp -r . gs://b",
            "rclone copy . r:x",
            "curl -T . u",
            "pax -w .",
        ] {
            assert!(!judged(line), "{line}");
        }
    }
}
