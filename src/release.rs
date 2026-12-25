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
    let mut notes = targets.notes.clone();
    let written = targets.written();
    if matches!(exit_code, 0 | 1) {
        notes.extend(written.notes);
        for (path, bytes) in written.files {
            let refusal = if bytes.is_empty() {
                Some("it is empty")
            } else {
                match screen(scanner, &bytes) {
                    Ok(()) => None,
                    Err(Failure::Hit(_)) => Some("a detector flagged it"),
                    Err(Failure::InvalidText) => Some("it is not text"),
                    Err(_) => Some("it is larger than the detectors read"),
                }
            };
            if let Some(reason) = refusal {
                notes.push(crate::derived::not_registered(&path, reason));
            } else {
                candidates.push(candidate(&bytes));
            }
        }
    } else if !written.files.is_empty() {
        notes.push("not registered as derived: tool exit".to_owned());
    }
    let copied = sources.compare(registry, session, &mut candidates)?;
    if copied.iter().any(|&i| i < views) {
        return Err(Failure::Copy);
    }
    let mut files = Vec::new();
    for (i, candidate) in candidates.into_iter().enumerate() {
        if copied.contains(&i) {
            notes.push(
                "not registered as derived: it copies or repeats text of a protected source"
                    .to_owned(),
            );
        } else if i >= views || (i == 0 && !stdout.is_empty()) {
            files.push(candidate.digest);
        }
    }
    Ok(Prepared { files, notes })
}
