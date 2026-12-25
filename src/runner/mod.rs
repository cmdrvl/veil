//! Local execution uses a separate host channel. The hook cannot open or
//! execute a staged script by recognizing a command prefix.
pub mod facts;
pub mod session;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Stale,
    Busy,
    Cancelled,
    Unavailable,
    FactUnavailable,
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
        }
    }
}
