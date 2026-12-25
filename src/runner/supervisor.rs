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
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn healthy(&self) -> Result<(), Error> {
        let state = self.state.lock().map_err(|_| Error::Uncontained)?;
        if state.quarantined {
            return Err(Error::Uncontained);
        }
        Ok(())
    }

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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod connections {
    use super::Error;
    use crate::runner::session::Role;
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };
    use std::io::{IoSlice, IoSliceMut};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    // Only the service accepts connections. The supervisor retains authority
    // and authenticates each original socket, never a forwarded UID or payload.
    pub fn intake() -> Result<(), Error> {
        let operator =
            UnixListener::from(rustix::io::dup(std::io::stdin()).map_err(|_| Error::Unavailable)?);
        let recipient =
            UnixListener::from(rustix::io::dup(std::io::stdout()).map_err(|_| Error::Unavailable)?);
        let parent =
            UnixStream::from(rustix::io::dup(std::io::stderr()).map_err(|_| Error::Unavailable)?);
        let listeners = [&operator, &recipient];
        loop {
            let mut fds = [
                PollFd::new(&operator, PollFlags::IN),
                PollFd::new(&recipient, PollFlags::IN),
                PollFd::new(&parent, PollFlags::HUP),
            ];
            poll(&mut fds, None).map_err(|_| Error::Cancelled)?;
            if !fds[2].revents().is_empty() {
                return Err(Error::Cancelled);
            }
            for (index, listener) in listeners.iter().enumerate() {
                if !fds[index].revents().contains(PollFlags::IN) {
                    continue;
                }
                let (socket, _) = listener.accept().map_err(|_| Error::Cancelled)?;
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                let rights = [socket.as_fd()];
                if !control.push(SendAncillaryMessage::ScmRights(&rights)) {
                    return Err(Error::Cancelled);
                }
                sendmsg(
                    &parent,
                    &[IoSlice::new(&[index as u8])],
                    &mut control,
                    SendFlags::NOSIGNAL,
                )
                .map_err(|_| Error::Cancelled)?;
            }
        }
    }

    pub(crate) struct Intake {
        child: Child,
        channel: UnixStream,
    }

    impl Intake {
        pub(crate) fn start(
            operator: UnixListener,
            recipient: UnixListener,
        ) -> Result<Self, Error> {
            let (channel, peer) = UnixStream::pair().map_err(|_| Error::Unavailable)?;
            channel
                .set_read_timeout(Some(Duration::from_millis(10)))
                .map_err(|_| Error::Unavailable)?;
            let child = Command::new(std::env::current_exe().map_err(|_| Error::Unavailable)?)
                .env_clear()
                .current_dir("/")
                .arg("intake")
                .stdin(Stdio::from(OwnedFd::from(operator)))
                .stdout(Stdio::from(OwnedFd::from(recipient)))
                .stderr(Stdio::from(OwnedFd::from(peer)))
                .spawn()
                .map_err(|_| Error::Unavailable)?;
            Ok(Self { child, channel })
        }

        pub(crate) fn receive(&mut self) -> Result<Option<(Role, UnixStream)>, Error> {
            if self
                .child
                .try_wait()
                .map_err(|_| Error::Unavailable)?
                .is_some()
            {
                return Err(Error::Cancelled);
            }
            let mut role = [0u8];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let message = match recvmsg(
                &self.channel,
                &mut [IoSliceMut::new(&mut role)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(message) => message,
                Err(rustix::io::Errno::AGAIN) => return Ok(None),
                Err(_) => return Err(Error::Cancelled),
            };
            if message.bytes != 1 || message.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
                return Err(Error::Cancelled);
            }
            let role = match role[0] {
                0 => Role::Operator,
                1 => Role::Recipient,
                _ => return Err(Error::Cancelled),
            };
            let Some(RecvAncillaryMessage::ScmRights(mut rights)) = control.drain().next() else {
                return Err(Error::Cancelled);
            };
            let socket = rights.next().ok_or(Error::Cancelled)?;
            Ok(Some((role, UnixStream::from(socket))))
        }
    }

    impl Drop for Intake {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) use connections::Intake;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use connections::intake;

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
