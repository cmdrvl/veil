//! What a command does with a directory it is given (bd-30b.6, bd-30b.10).
//!
//! A command that carries whole trees names everything beneath the directory.
//! When it prints that, a protected file under the directory is read. When it
//! copies, packs, builds, fetches or sends, nothing of the file is shown, and
//! nobody named it: the command is logged. This module tells these apart.
//! Whatever it does not recognise counts as printing.

use super::decompose::{PROCESS_SUBSTITUTION, SUBSTITUTION};
use super::{DirectoryUse, command_name, egress};

/// What `program` does with a directory among `args`, the words it is handed.
///
/// The name is taken at its word, even where the command changes what names run
/// (`DOCKER_BUILDKIT=1 docker build .` counts as doing so). For a program veil
/// does not know, a directory is only a name, so holding `cp` to more because it
/// may be another program would protect nothing.
pub(super) fn directory_use(program: &str, args: &[String]) -> DirectoryUse {
    use DirectoryUse::{Kept, Sent, Shown};

    if args.iter().any(|arg| is_a_stream(arg)) {
        return Shown;
    }
    let kept_if = |kept: bool| if kept { Kept } else { Shown };
    // a transfer shows nothing whichever way it goes, `$DEST` included
    let transfer = |transfers: bool, stays: bool| match (transfers, stays) {
        (false, _) => Shown,
        (true, true) => Kept,
        (true, false) => Sent,
    };
    let has_verb = |verbs: &[&str]| args.iter().any(|arg| verbs.contains(&arg.as_str()));

    match command_name(program) {
        "cp" | "mv" | "ditto" | "install" | "zip" => Kept,
        "tar" => tar_use(args),
        "gzip" | "bzip2" | "xz" => {
            kept_if(!has_flag(args, &['c']) && !has_long(args, &["--st", "--to"]))
        }
        "unzip" => kept_if(!has_flag(args, &['p', 'c'])),
        "7z" | "7za" => kept_if(!args.iter().any(|arg| arg.starts_with("-so"))),
        "docker" | "podman" => kept_if(is_image_build(args) && !build_is_printed(args)),
        "rsync" => transfer(true, is_local_copy(args) || only_fetches(args)),
        "scp" => transfer(true, only_fetches(args)),
        "sftp" => kept_if(only_fetches(args)),
        "aws" => {
            // behind global options, which take values: `--profile x s3 sync`
            let verb = args.windows(2).position(|pair| {
                pair[0] == "s3" && matches!(pair[1].as_str(), "cp" | "sync" | "mv")
            });
            transfer(
                verb.is_some(),
                verb.is_some_and(|at| only_fetches(&args[at + 2..])),
            )
        }
        "gsutil" => transfer(
            has_verb(&["cp", "rsync", "mv"]),
            fetches_after_verb(args, &["cp", "rsync", "mv"]),
        ),
        "rclone" if has_long(args, &["--dump"]) => Shown,
        "rclone" => {
            const VERBS: &[&str] = &["copy", "copyto", "sync", "move", "moveto"];
            transfer(has_verb(VERBS), fetches_after_verb(args, VERBS))
        }
        _ if egress::only_sends(program, args) => Sent,
        _ => Shown,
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
/// them, since which options take one is not known here: the callers take a word
/// that fits nowhere for a sign that the tree is sent.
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
/// directory named is where a download is written.
fn only_fetches(args: &[String]) -> bool {
    operands(args)
        .split_last()
        .is_some_and(|(target, sources)| {
            !sources.is_empty() && !is_remote(target) && sources.iter().all(|word| is_remote(word))
        })
}

/// [`only_fetches`] for the words after the subcommand, one of `verbs`.
fn fetches_after_verb(args: &[String], verbs: &[&str]) -> bool {
    args.iter()
        .position(|arg| verbs.contains(&arg.as_str()))
        .is_some_and(|at| only_fetches(&args[at + 1..]))
}

/// `tar` unpacking, listing, or packing into a file. With no archive named it
/// packs to standard output.
fn tar_use(args: &[String]) -> DirectoryUse {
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
            return DirectoryUse::Shown;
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
                _ if name.starts_with("to") => return DirectoryUse::Shown,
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
                return DirectoryUse::Shown;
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

    match archive {
        Some(file) if packs && !is_a_stream(file) => {
            if is_remote(file) {
                DirectoryUse::Sent
            } else {
                DirectoryUse::Kept
            }
        }
        _ if !packs && unpacks => DirectoryUse::Kept,
        _ => DirectoryUse::Shown,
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
    use super::DirectoryUse::{Kept, Sent, Shown};
    use super::*;

    fn judged(line: &str) -> DirectoryUse {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        directory_use(&words[0], &words[1..])
    }

    #[test]
    fn what_is_copied_packed_built_or_fetched_here_is_kept() {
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
            "aws --profile p s3 sync s3://b/x .",
            "gsutil -m cp -r gs://b/x .",
            "rclone copy r:x .",
        ] {
            assert_eq!(judged(line), Kept, "{line}");
        }
    }

    /// Reversed in bd-30b.10: these were refused, though they show nothing.
    #[test]
    fn a_tree_that_goes_elsewhere_is_sent() {
        for line in [
            "tar cf host:/b.tar .",
            "rsync -a ./ host:b",
            "rsync -a ./ rsync://host/b",
            "rsync -a ./ $DEST",
            "rsync -a host:x ./ host:y",
            "scp -r . host:",
            "scp -r . b",
            "scp -v -r . $HOST:x",
            "aws s3 sync . s3://b",
            "aws s3 cp --recursive . s3://b",
            "aws --profile p --region r s3 sync . s3://b --delete",
            "aws s3 cp --exclude s3://x . s3://b",
            "gsutil cp -r . gs://b",
            "gsutil -m rsync -r . gs://b",
            "rclone copy . r:x",
            "az storage blob upload-batch -s . -d c",
        ] {
            assert_eq!(judged(line), Sent, "{line}");
        }
    }

    #[test]
    fn what_is_printed_or_not_recognised_is_shown() {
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
            "aws s3 cp . -",
            "aws s3api put-object --body .",
            "aws s3 ls .",
            "aws",
            "gsutil cat .",
            "rclone cat .",
            "rclone copy . r:x --dump bodies",
            "sftp . host:",
            "curl file:///x -T .",
            "pax -w .",
        ] {
            assert_eq!(judged(line), Shown, "{line}");
        }
    }
}
