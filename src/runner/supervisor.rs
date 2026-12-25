//! A supervisor owns the job slots and their lifecycle. A slot is never
//! returned to the pool until the backend has confirmed teardown.
use super::Error;
use std::sync::{Arc, Mutex};

const MAX_JOBS: usize = 4;
const MAX_SESSIONS: usize = 16;

#[derive(Default)]
struct State {
    sessions: usize,
    jobs: usize,
    quarantined: bool,
}

#[derive(Default, Clone)]
pub struct Supervisor {
    state: Arc<Mutex<State>>,
}

pub struct Lease {
    state: Arc<Mutex<State>>,
}

pub struct Job {
    state: Arc<Mutex<State>>,
    reaped: bool,
}

impl Supervisor {
    pub fn session(&self) -> Result<Lease, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Uncontained)?;
        if state.quarantined {
            return Err(Error::Uncontained);
        }
        if state.sessions == MAX_SESSIONS {
            return Err(Error::Busy);
        }
        state.sessions += 1;
        Ok(Lease {
            state: self.state.clone(),
        })
    }
}

impl Lease {
    pub fn job(&self) -> Result<Job, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Uncontained)?;
        if state.quarantined {
            return Err(Error::Uncontained);
        }
        if state.jobs == MAX_JOBS {
            return Err(Error::Busy);
        }
        state.jobs += 1;
        Ok(Job {
            state: self.state.clone(),
            reaped: false,
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.sessions -= 1;
        }
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl Job {
    pub(super) fn reaped(mut self) {
        self.reaped = true;
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if self.reaped {
                state.jobs -= 1;
            } else {
                state.quarantined = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_shared_and_cannot_be_reused_before_cleanup() {
        let host = Supervisor::default();
        let leases = (0..16).map(|_| host.session().unwrap()).collect::<Vec<_>>();
        assert!(matches!(host.session(), Err(Error::Busy)));
        let mut jobs = leases[..4]
            .iter()
            .map(|lease| lease.job().unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(leases[4].job(), Err(Error::Busy)));
        jobs.pop().unwrap().reaped();
        leases[4].job().unwrap().reaped();
        drop(jobs);
        assert!(matches!(leases[4].job(), Err(Error::Uncontained)));
    }
}
