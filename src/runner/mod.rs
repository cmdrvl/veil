//! Local execution uses a separate host channel. The hook cannot open or
//! execute a staged script by recognizing a command prefix.
pub mod facts;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod service;
pub mod session;
pub mod supervisor;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Stale,
    Busy,
    Cancelled,
    Unavailable,
    FactUnavailable,
    Timeout,
    Uncontained,
    Limit,
    Failed,
    Withheld,
    AuditFailed,
}

impl Error {
    fn parse(code: &str) -> Result<Self, Error> {
        [
            Self::Invalid,
            Self::Denied,
            Self::Stale,
            Self::Busy,
            Self::Cancelled,
            Self::Unavailable,
            Self::FactUnavailable,
            Self::Timeout,
            Self::Uncontained,
            Self::Limit,
            Self::Failed,
            Self::Withheld,
            Self::AuditFailed,
        ]
        .into_iter()
        .find(|error| error.code() == code)
        .ok_or(Self::Invalid)
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "run_invalid",
            Self::Denied => "run_denied",
            Self::Stale => "run_stale",
            Self::Busy => "run_busy",
            Self::Cancelled => "run_cancelled",
            Self::Unavailable => "run_unavailable",
            Self::FactUnavailable => "run_fact_unavailable",
            Self::Timeout => "run_timeout",
            Self::Uncontained => "run_uncontained",
            Self::Limit => "run_limit",
            Self::Failed => "run_failed",
            Self::Withheld => "run_withheld",
            Self::AuditFailed => "run_audit_failed",
        }
    }
}

use serde::{Deserialize, Serialize};
use session::{Channels, Request, Role, read_frame, write_frame};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub const MAX_RESULT: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Ready,
    Staged { script: String },
    Granted { grant: String },
    Revoked,
    Result { stdout: String, stderr: String },
    Refused { code: String },
}

impl Response {
    pub fn validate(&self, request: &Request) -> Result<(), Error> {
        match (request, self) {
            (_, Self::Refused { code }) => Err(Error::parse(code)?),
            (Request::Status, Self::Ready) => Ok(()),
            (
                Request::StageV1 { .. } | Request::Load { .. } | Request::Refresh { .. },
                Self::Staged { script },
            )
            | (Request::Grant { .. }, Self::Granted { grant: script }) => {
                blake3::Hash::from_hex(script).map_err(|_| Error::Invalid)?;
                Ok(())
            }
            (Request::Revoke { .. } | Request::RevokeGrant { .. }, Self::Revoked) => Ok(()),
            (Request::RunV1 { .. }, Self::Result { stdout, stderr }) => {
                if stdout.len() + stderr.len() > MAX_RESULT
                    || stdout.contains('\0')
                    || stderr.contains('\0')
                {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }
}

pub fn request(path: &Path, message: &Request) -> Result<Response, Error> {
    message.check_role(Role::Recipient)?;
    exchange(path, message)
}

pub fn operator_request(path: &Path, message: &Request) -> Result<Response, Error> {
    message.check_role(Role::Operator)?;
    exchange(path, message)
}

pub fn status(path: &Path) -> Result<(), Error> {
    exchange(path, &Request::Status).map(|_| ())
}

fn exchange(path: &Path, message: &Request) -> Result<Response, Error> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(Error::Unavailable);
    }
    let mut socket = UnixStream::connect(path).map_err(|_| Error::Unavailable)?;
    let uid = rustix::process::geteuid().as_raw();
    // Root owns the listening socket. The recipient never supplies the service UID.
    let channels = Channels {
        service: 0,
        operator: u32::MAX,
        recipient: uid,
    };
    channels.verify_service(&socket)?;
    write_frame(&mut socket, message)?;
    // Wait for the first byte separately from the one-second frame deadline.
    let mut fds = [rustix::event::PollFd::new(
        &socket,
        rustix::event::PollFlags::IN,
    )];
    let timeout = rustix::event::Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    if rustix::event::poll(&mut fds, Some(&timeout)).map_err(|_| Error::Cancelled)? == 0 {
        return Err(Error::Cancelled);
    }
    let response: Response = read_frame(&mut socket)?;
    response.validate(message)?;
    Ok(response)
}
