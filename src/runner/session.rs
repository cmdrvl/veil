//! Per-recipient session state. The host supplies the authority and inventory.
//! A script handle selects a version inside that session, never a live path.
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::Error;
use rustix::fs::{Mode, OFlags, openat};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const MAX_SCRIPT: usize = 256 * 1024;
const MAX_SCRIPTS: usize = 16;
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
const TRANSFER: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    pub recipient: u32,
    pub project: String,
    pub runtime: [u8; 32],
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Operator,
    Recipient,
}

pub struct Channels {
    pub operator: u32,
    pub recipient: u32,
    pub service: u32,
}

impl Channels {
    pub(super) fn role(&self, uid: Option<u32>) -> Result<Role, Error> {
        if self.operator == self.recipient
            || self.operator == self.service
            || self.recipient == self.service
        {
            return Err(Error::Denied);
        }
        match uid {
            Some(uid) if uid == self.operator => Ok(Role::Operator),
            Some(uid) if uid == self.recipient => Ok(Role::Recipient),
            _ => Err(Error::Denied),
        }
    }

    pub fn authenticate(&self, socket: &UnixStream, listener: Role) -> Result<(), Error> {
        if self.role(peer(socket)?)? != listener {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn receive(
        &self,
        socket: &mut UnixStream,
        listener: Role,
        session: &Session,
    ) -> Result<Request, Error> {
        self.authenticate(socket, listener)?;
        if session.closed || self.recipient != session.authority.recipient {
            return Err(Error::Denied);
        }
        let request: Request = read_frame(socket)?;
        request.check_role(listener)?;
        Ok(request)
    }

    pub fn verify_service(&self, socket: &UnixStream) -> Result<(), Error> {
        if self.operator == self.recipient
            || self.operator == self.service
            || self.recipient == self.service
            || peer(socket)? != Some(self.service)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn peer(socket: &UnixStream) -> Result<Option<u32>, Error> {
    rustix::net::sockopt::socket_peercred(socket)
        .map(|cred| Some(cred.uid.as_raw()))
        .map_err(|_| Error::Denied)
}

#[cfg(not(target_os = "linux"))]
fn peer(_: &UnixStream) -> Result<Option<u32>, Error> {
    Err(Error::Unavailable)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields, rename_all = "snake_case")]
pub enum Request {
    Status,
    StageV1 {
        literal: String,
    },
    RunV1 {
        script: String,
        input: Option<String>,
    },
    Load {
        snapshot: String,
    },
    Refresh {
        snapshot: String,
        script: String,
    },
    Revoke {
        script: String,
    },
    Grant {
        snapshot: String,
        expires_unix: u64,
    },
    RevokeGrant {
        grant: String,
    },
}

impl Request {
    pub fn check_role(&self, role: Role) -> Result<(), Error> {
        let required = match self {
            Self::StageV1 { .. } | Self::RunV1 { .. } => Role::Recipient,
            _ => Role::Operator,
        };
        if role != required {
            return Err(Error::Denied);
        }
        if let Self::StageV1 { literal } = self
            && literal.len() > MAX_SCRIPT
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Cancelled)
}

fn take(
    socket: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
    eof: Error,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        socket
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Cancelled)?;
        let n = socket.read(bytes).map_err(|_| Error::Cancelled)?;
        if n == 0 {
            return Err(eof);
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

pub fn read_frame<T: DeserializeOwned>(socket: &mut UnixStream) -> Result<T, Error> {
    let deadline = Instant::now() + TRANSFER;
    let mut prefix = [0; 4];
    take(socket, &mut prefix, deadline, Error::Cancelled)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let mut bytes = vec![0; length];
    take(socket, &mut bytes, deadline, Error::Invalid)?;
    socket
        .set_read_timeout(Some(remaining(deadline)?))
        .map_err(|_| Error::Cancelled)?;
    if socket.read(&mut [0]).map_err(|_| Error::Cancelled)? != 0 {
        return Err(Error::Invalid);
    }
    decode(&bytes)
}

/// Internally tagged enums can silently take the last repeated field.
/// Validate the flat wire object before deserializing the typed message.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    struct Unique;
    impl<'de> serde::de::Visitor<'de> for Unique {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a flat object with unique keys")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut fields: M) -> Result<(), M::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = fields.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                fields.next_value::<serde::de::IgnoredAny>()?;
            }
            Ok(())
        }
    }
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_map(&mut parser, Unique).map_err(|_| Error::Invalid)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
}

pub fn write_frame(socket: &mut UnixStream, message: &impl Serialize) -> Result<(), Error> {
    let bytes = serde_json::to_vec(message).map_err(|_| Error::Invalid)?;
    if bytes.len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now() + TRANSFER;
    for mut part in [
        u32::try_from(bytes.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes()
            .as_slice(),
        bytes.as_slice(),
    ] {
        while !part.is_empty() {
            socket
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(|_| Error::Cancelled)?;
            let n = socket.write(part).map_err(|_| Error::Cancelled)?;
            if n == 0 {
                return Err(Error::Cancelled);
            }
            part = &part[n..];
        }
    }
    socket
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| Error::Cancelled)
}
/// The inventory names a trusted directory and digest. Open each component
/// relative to its parent descriptor so replacing a directory cannot redirect
/// the read. The caller supplies the root and the digest from host policy.
pub fn snapshot(
    root: &File,
    name: &Path,
    digest: &[u8; 32],
    limit: usize,
) -> Result<Vec<u8>, Error> {
    let parent = root.metadata().map_err(|_| Error::Denied)?;
    if !parent.is_dir() || parent.mode() & 0o022 != 0 {
        return Err(Error::Denied);
    }
    let mut directory = root.try_clone().map_err(|_| Error::Denied)?;
    let mut components = name.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(part) = component else {
            return Err(Error::Denied);
        };
        let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        if components.peek().is_some() {
            flags |= OFlags::DIRECTORY;
        }
        let file =
            File::from(openat(&directory, part, flags, Mode::empty()).map_err(|_| Error::Denied)?);
        let before = file.metadata().map_err(|_| Error::Denied)?;
        if before.mode() & 0o022 != 0 || before.uid() != parent.uid() {
            return Err(Error::Denied);
        }
        if components.peek().is_some() {
            directory = file;
            continue;
        }
        if !before.is_file() || before.nlink() != 1 || before.len() > limit as u64 {
            return Err(Error::Denied);
        }
        let mut bytes =
            Vec::with_capacity(usize::try_from(before.len()).map_err(|_| Error::Denied)?);
        (&file)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Denied)?;
        let after = file.metadata().map_err(|_| Error::Denied)?;
        if after.nlink() != 1
            || after.len() != before.len()
            || bytes.len() as u64 != before.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || blake3::hash(&bytes).as_bytes() != digest
        {
            return Err(Error::Stale);
        }
        return Ok(bytes);
    }
    Err(Error::Denied)
}

struct Script {
    handle: String,
    bytes: Arc<[u8]>,
}

pub struct Pinned {
    handle: String,
    bytes: Arc<[u8]>,
}

impl Pinned {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Hold a session's lock during pinning, revocation and the final release
/// decision. Never hold it across execution or an audit write.
pub struct Session {
    authority: Authority,
    nonce: [u8; 16],
    next: u64,
    scripts: VecDeque<Script>,
    pub(super) grants: Vec<super::facts::Grant>,
    closed: bool,
}

impl Session {
    pub fn new(authority: Authority) -> Result<Self, Error> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| Error::Unavailable)?;
        Ok(Self {
            authority,
            nonce,
            next: 0,
            scripts: VecDeque::new(),
            grants: Vec::new(),
            closed: false,
        })
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.scripts.clear();
        self.grants.clear();
    }

    pub fn authorize(&self, authority: &Authority) -> Result<(), Error> {
        if self.closed || &self.authority != authority {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) fn handle(&mut self) -> Result<String, Error> {
        self.next = self.next.checked_add(1).ok_or(Error::Busy)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.nonce);
        hasher.update(&self.next.to_be_bytes());
        Ok(hasher.finalize().to_hex().to_string())
    }

    fn insert(&mut self, bytes: Vec<u8>, replace: Option<&str>) -> Result<String, Error> {
        if bytes.len() > MAX_SCRIPT || bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
            return Err(Error::Invalid);
        }
        let position = if let Some(old) = replace {
            Some(self.position(old)?)
        } else if self.scripts.len() == MAX_SCRIPTS {
            Some(
                self.scripts
                    .iter()
                    .position(|entry| Arc::strong_count(&entry.bytes) == 1)
                    .ok_or(Error::Busy)?,
            )
        } else {
            None
        };
        let handle = self.handle()?;
        if let Some(index) = position {
            self.scripts.remove(index);
        }
        self.scripts.push_back(Script {
            handle: handle.clone(),
            bytes: bytes.into(),
        });
        Ok(handle)
    }

    pub fn stage(&mut self, authority: &Authority, literal: String) -> Result<String, Error> {
        self.authorize(authority)?;
        self.insert(literal.into_bytes(), None)
    }

    pub fn load(
        &mut self,
        authority: &Authority,
        root: &File,
        path: &Path,
        digest: &[u8; 32],
        replace: Option<&str>,
    ) -> Result<String, Error> {
        self.authorize(authority)?;
        let bytes = snapshot(root, path, digest, MAX_SCRIPT)?;
        self.insert(bytes, replace)
    }

    fn position(&self, handle: &str) -> Result<usize, Error> {
        let requested = blake3::Hash::from_hex(handle).map_err(|_| Error::Stale)?;
        self.scripts
            .iter()
            .position(|entry| {
                blake3::Hash::from_hex(&entry.handle).is_ok_and(|hash| hash == requested)
            })
            .ok_or(Error::Stale)
    }

    pub fn revoke(&mut self, authority: &Authority, handle: &str) -> Result<(), Error> {
        self.authorize(authority)?;
        self.scripts.remove(self.position(handle)?);
        Ok(())
    }

    pub fn pin(&mut self, authority: &Authority, handle: &str) -> Result<Pinned, Error> {
        self.authorize(authority)?;
        let entry = self
            .scripts
            .remove(self.position(handle)?)
            .ok_or(Error::Stale)?;
        let pin = Pinned {
            handle: entry.handle.clone(),
            bytes: entry.bytes.clone(),
        };
        self.scripts.push_back(entry);
        Ok(pin)
    }

    pub fn deliver<T>(&self, authority: &Authority, pin: &Pinned, buffered: T) -> Result<T, Error> {
        self.release(authority, pin)?;
        Ok(buffered)
    }

    pub fn release(&self, authority: &Authority, pin: &Pinned) -> Result<(), Error> {
        self.authorize(authority)?;
        let entry = &self.scripts[self.position(&pin.handle)?];
        if !Arc::ptr_eq(&entry.bytes, &pin.bytes) {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn authority() -> Authority {
        Authority {
            recipient: 42,
            project: "public".to_owned(),
            runtime: [7; 32],
            generation: 1,
        }
    }

    fn directory() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("veil-runner-{}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn refresh_binds_exact_bytes_even_when_size_and_time_match() {
        let dir = directory();
        let path = dir.join("report.sh");
        let root = File::open(&dir).unwrap();
        let auth = authority();
        let mut session = Session::new(auth.clone()).unwrap();
        let a = b"echo A";
        let b = b"echo B";
        fs::write(&path, a).unwrap();
        let initial = fs::metadata(&path).unwrap().modified().unwrap();
        let name = Path::new("report.sh");
        let first = session
            .load(&auth, &root, name, blake3::hash(a).as_bytes(), None)
            .unwrap();
        let pin = session.pin(&auth, &first).unwrap();
        fs::write(&path, b).unwrap();
        File::open(&path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(initial))
            .unwrap();
        assert_eq!(session.pin(&auth, &first).unwrap().bytes(), a);
        assert_eq!(
            session.load(&auth, &root, name, blake3::hash(a).as_bytes(), Some(&first)),
            Err(Error::Stale)
        );
        assert_eq!(session.release(&auth, &pin), Ok(()));
        let next = session
            .load(&auth, &root, name, blake3::hash(b).as_bytes(), Some(&first))
            .unwrap();
        assert_ne!(first, next);
        assert_eq!(session.release(&auth, &pin), Err(Error::Stale));
        assert_eq!(session.pin(&auth, &next).unwrap().bytes(), b);
        fs::rename(&path, dir.join("moved")).unwrap();
        assert_eq!(session.pin(&auth, &next).unwrap().bytes(), b);
        assert_eq!(
            session.load(&auth, &root, name, blake3::hash(b).as_bytes(), None),
            Err(Error::Denied)
        );
    }

    #[test]
    fn inventory_rejects_linked_and_untrusted_paths() {
        let dir = directory();
        let root = File::open(&dir).unwrap();
        let digest = blake3::hash(b"ok");
        fs::write(dir.join("plain"), b"ok").unwrap();
        symlink("plain", dir.join("alias")).unwrap();
        symlink(".", dir.join("parent")).unwrap();
        fs::hard_link(dir.join("plain"), dir.join("hard")).unwrap();
        for name in [
            "alias",
            "parent/plain",
            "plain",
            "hard",
            ".",
            "/etc",
            "../file",
        ] {
            assert_eq!(
                snapshot(&root, Path::new(name), digest.as_bytes(), MAX_SCRIPT),
                Err(Error::Denied)
            );
        }
        let socket = std::os::unix::net::UnixListener::bind(dir.join("socket")).unwrap();
        assert_eq!(
            snapshot(&root, Path::new("socket"), digest.as_bytes(), MAX_SCRIPT),
            Err(Error::Denied)
        );
        drop(socket);
    }

    #[test]
    fn pins_prevent_eviction_and_revocation_blocks_late_release() {
        let auth = authority();
        let mut session = Session::new(auth.clone()).unwrap();
        let mut pins = Vec::new();
        for _ in 0..MAX_SCRIPTS {
            let handle = session.stage(&auth, "x".repeat(MAX_SCRIPT)).unwrap();
            pins.push(session.pin(&auth, &handle).unwrap());
        }
        assert_eq!(
            session.stage(&auth, "x".repeat(MAX_SCRIPT + 1)),
            Err(Error::Invalid)
        );
        assert_eq!(session.stage(&auth, "echo ok".to_owned()), Err(Error::Busy));
        let old = pins[0].handle.clone();
        pins.remove(0);
        let fresh = session.stage(&auth, "echo ok".to_owned()).unwrap();
        assert!(matches!(session.pin(&auth, &old), Err(Error::Stale)));
        let pin = session.pin(&auth, &fresh).unwrap();
        assert_eq!(session.release(&auth, &pin), Ok(()));
        let mut changed = auth.clone();
        changed.generation += 1;
        assert_eq!(session.release(&changed, &pin), Err(Error::Denied));
        changed = auth.clone();
        changed.runtime[0] ^= 1;
        assert_eq!(session.release(&changed, &pin), Err(Error::Denied));
        let mut other = Session::new(auth.clone()).unwrap();
        assert!(matches!(other.pin(&auth, &fresh), Err(Error::Stale)));
        session.revoke(&auth, &fresh).unwrap();
        assert_eq!(session.release(&auth, &pin), Err(Error::Stale));
        session.close();
        assert_eq!(session.release(&auth, &pins[0]), Err(Error::Denied));
    }

    #[test]
    fn a_racing_writer_never_changes_approved_bytes() {
        let dir = directory();
        let root = File::open(&dir).unwrap();
        let name = Path::new("build.sh");
        let approved = vec![b'a'; MAX_SCRIPT];
        let digest = blake3::hash(&approved);
        let path = dir.join(name);
        fs::write(&path, &approved).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..32 {
                    fs::write(&path, vec![b'b'; MAX_SCRIPT]).unwrap();
                    fs::write(&path, &approved).unwrap();
                }
            });
            for _ in 0..32 {
                match snapshot(&root, name, digest.as_bytes(), MAX_SCRIPT) {
                    Ok(bytes) => assert_eq!(bytes, approved),
                    Err(Error::Denied | Error::Stale) => (),
                    other => panic!("unexpected result {other:?}"),
                }
            }
        });
        assert_eq!(
            snapshot(&root, name, digest.as_bytes(), MAX_SCRIPT).unwrap(),
            approved
        );
    }

    #[test]
    fn concurrent_eviction_respects_pins_and_revocation() {
        let auth = authority();
        let mut session = Session::new(auth.clone()).unwrap();
        let handle = session.stage(&auth, "echo pinned".to_owned()).unwrap();
        let pin = session.pin(&auth, &handle).unwrap();
        let session = std::sync::Mutex::new(session);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for i in 0..32 {
                        session
                            .lock()
                            .unwrap()
                            .stage(&auth, format!("echo {i}"))
                            .unwrap();
                    }
                });
            }
        });
        let mut session = session.lock().unwrap();
        assert_eq!(session.release(&auth, &pin), Ok(()));
        session.revoke(&auth, &handle).unwrap();
        assert_eq!(session.release(&auth, &pin), Err(Error::Stale));
    }

    #[test]
    fn encoded_and_decoded_limits_are_independent() {
        let prefix = r#"{"op":"stage_v1","literal":""#;
        let suffix = "\"}";
        for n in [MAX_FRAME - 1, MAX_FRAME, MAX_FRAME + 1] {
            let text = format!(
                "{prefix}{}{suffix}",
                "x".repeat(n - prefix.len() - suffix.len())
            );
            let parsed = decode::<Request>(text.as_bytes());
            assert_eq!(parsed.is_ok(), n <= MAX_FRAME);
            if let Ok(request) = parsed {
                assert_eq!(request.check_role(Role::Recipient), Err(Error::Invalid));
            }
        }
        for n in [MAX_SCRIPT - 1, MAX_SCRIPT, MAX_SCRIPT + 1] {
            let request = Request::StageV1 {
                literal: "x".repeat(n),
            };
            assert_eq!(request.check_role(Role::Recipient).is_ok(), n <= MAX_SCRIPT);
        }
        assert!(decode::<Request>(b"\xff").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_binds_the_recipient_to_its_session_and_withholds_revoked_output() {
        let dir = directory();
        let listener = std::os::unix::net::UnixListener::bind(dir.join("recipient.sock")).unwrap();
        let mut client = UnixStream::connect(dir.join("recipient.sock")).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let uid = peer(&server).unwrap().unwrap();
        let channels = Channels {
            operator: uid.wrapping_add(1),
            recipient: uid,
            service: uid.wrapping_add(2),
        };
        let mut auth = authority();
        auth.recipient = uid;
        let mut session = Session::new(auth.clone()).unwrap();
        let root = File::open(&dir).unwrap();
        let bytes = b"echo approved";
        fs::write(dir.join("public.sh"), bytes).unwrap();
        let script = session
            .load(
                &auth,
                &root,
                Path::new("public.sh"),
                blake3::hash(bytes).as_bytes(),
                None,
            )
            .unwrap();
        write_frame(
            &mut client,
            &Request::RunV1 {
                script: script.clone(),
                input: None,
            },
        )
        .unwrap();
        let mut other = auth.clone();
        other.recipient = uid.wrapping_add(3);
        assert!(matches!(
            channels.receive(&mut server, Role::Recipient, &Session::new(other).unwrap()),
            Err(Error::Denied)
        ));
        let Request::RunV1 { script, .. } = channels
            .receive(&mut server, Role::Recipient, &session)
            .unwrap()
        else {
            panic!("expected run request")
        };
        let pin = session.pin(&auth, &script).unwrap();
        assert_eq!(pin.bytes(), bytes);
        assert_eq!(
            session.deliver(&auth, &pin, b"approved".to_vec()).unwrap(),
            b"approved"
        );
        session.revoke(&auth, &script).unwrap();
        assert_eq!(
            session.deliver(&auth, &pin, b"buffered".to_vec()),
            Err(Error::Stale)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_peer_identity_must_match_the_listener_role() {
        let (client, server) = UnixStream::pair().unwrap();
        let uid = peer(&client).unwrap().unwrap();
        let channels = Channels {
            operator: uid.wrapping_add(1),
            recipient: uid,
            service: uid.wrapping_add(2),
        };
        assert_eq!(channels.authenticate(&server, Role::Recipient), Ok(()));
        assert_eq!(
            channels.authenticate(&server, Role::Operator),
            Err(Error::Denied)
        );
        assert_eq!(channels.verify_service(&client), Err(Error::Denied));
    }

    #[test]
    fn frames_and_roles_reject_untrusted_control_and_ambiguous_payloads() {
        let roles = Channels {
            operator: 1,
            recipient: 2,
            service: 3,
        };
        assert_eq!(roles.role(None), Err(Error::Denied));
        assert_eq!(roles.role(Some(1)), Ok(Role::Operator));
        assert_eq!(roles.role(Some(2)), Ok(Role::Recipient));
        assert_eq!(
            Channels {
                operator: 1,
                recipient: 1,
                service: 3
            }
            .role(Some(1)),
            Err(Error::Denied)
        );
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        write_frame(
            &mut sender,
            &Request::Load {
                snapshot: "report".to_owned(),
            },
        )
        .unwrap();
        let request: Request = read_frame(&mut receiver).unwrap();
        assert_eq!(request.check_role(Role::Recipient), Err(Error::Denied));
        assert_eq!(request.check_role(Role::Operator), Ok(()));
        for body in [
            r#"{"op":"stage_v1","literal":"a","literal":"b"}"#,
            r#"{"op":"run_v1","script":"id","path":"/"}"#,
            r#"{"op":"load","snapshot":"x","op":"load"}"#,
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            sender.write_all(body.as_bytes()).unwrap();
            sender.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(
                matches!(read_frame::<Request>(&mut receiver), Err(Error::Invalid)),
                "{body}"
            );
        }
        for size in [0, MAX_FRAME + 1, MAX_FRAME] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(&(size as u32).to_be_bytes()).unwrap();
            sender.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(matches!(
                read_frame::<Request>(&mut receiver),
                Err(Error::Invalid)
            ));
        }
    }
}
