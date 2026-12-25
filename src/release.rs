//! Prepare a result in private. The broker owns authorization, auditing and
//! publication. Screening alone can never grant access to an arbitrary tool.

use crate::broker_output::{BrokerOutputScanner, MAX_BROKER_OUTPUT_BYTES, visit_streams};
use crate::derived::{OutTargets, Registry, Sources};

#[derive(Debug)]
pub(crate) enum Failure {
    Copy,
    Incomplete,
    InvalidText,
    Hit(Vec<boundary_detectors::Finding>),
    Limit,
}

impl Failure {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Copy => "broker_output_copy",
            Self::Incomplete => "broker_output_unverified",
            Self::InvalidText | Self::Hit(_) => "broker_output_denied",
            Self::Limit => "broker_output_too_large",
        }
    }
}

pub(crate) struct Candidate {
    pub(crate) digest: String,
    pub(crate) bytes: Vec<u8>,
}

fn screen(scanner: &BrokerOutputScanner, bytes: &[u8]) -> Result<(), Failure> {
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return Err(Failure::InvalidText);
    }
    let findings = scanner.scan(bytes).map_err(|_| Failure::Limit)?;
    if !findings.is_empty() {
        return Err(Failure::Hit(findings));
    }
    Ok(())
}

#[cfg(all(feature = "local-runner", target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn screen_result(
    scanner: &BrokerOutputScanner,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), Failure> {
    visit_streams(stdout, stderr, |bytes| {
        screen(scanner, bytes)?;
        Ok(true)
    })
}

fn candidate(bytes: &[u8]) -> Candidate {
    Candidate {
        digest: boundary_detectors::hash_match(bytes),
        bytes: crate::derived::normalized(bytes),
    }
}

pub(crate) struct Prepared {
    pub(crate) files: Vec<String>,
    pub(crate) notes: Vec<String>,
}

pub(crate) fn prepare(
    scanner: &BrokerOutputScanner,
    registry: &Registry,
    session: Option<&str>,
    sources: &Sources,
    targets: &OutTargets,
    streams: (&[u8], &[u8]),
    exit_code: i32,
) -> Result<Prepared, Failure> {
    let (stdout, stderr) = streams;
    if stdout.len().saturating_add(stderr.len()) > MAX_BROKER_OUTPUT_BYTES {
        return Err(Failure::Limit);
    }
    let mut candidates = Vec::new();
    visit_streams(stdout, stderr, |bytes| {
        screen(scanner, bytes)?;
        candidates.push(candidate(bytes));
        Ok(true)
    })?;
    let views = candidates.len();
    let mut notes = Vec::new();
    if targets.preexisting {
        notes.push("file_preexisting".to_owned());
    }
    let mut unverified = targets.unverified;
    let mut withheld = false;
    if matches!(exit_code, 0 | 1) {
        let written = targets.written();
        unverified |= written.unverified;
        for (_, bytes) in written.files {
            if bytes.is_empty() || screen(scanner, &bytes).is_err() {
                withheld = true;
            } else {
                candidates.push(candidate(&bytes));
            }
        }
    } else if targets.has_new_targets() {
        notes.push("file_exit".to_owned());
    }
    if unverified {
        notes.push("file_unverified".to_owned());
    }
    let copied = sources.compare(registry, session, &mut candidates)?;
    if copied.iter().any(|&i| i < views) {
        return Err(Failure::Copy);
    }
    let mut files = Vec::new();
    for (i, candidate) in candidates.into_iter().enumerate() {
        if copied.contains(&i) {
            withheld = true;
        } else if i >= views || (i == 0 && !stdout.is_empty()) {
            files.push(candidate.digest);
        }
    }
    if withheld {
        notes.push("file_withheld".to_owned());
    }
    Ok(Prepared { files, notes })
}
