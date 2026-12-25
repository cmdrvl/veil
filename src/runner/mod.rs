//! Local execution uses a separate host channel. The hook cannot open or
//! execute a staged script by recognizing a command prefix.
pub mod facts;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod linux;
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
}

impl Error {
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
        }
    }
}
