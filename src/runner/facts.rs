//! Only the approved scalar survives grant creation. The worker never gets the
//! snapshot, the source path, or the ability to choose a filter.
use super::{
    Error,
    session::{Authority, Session, snapshot},
};
use std::{fs::File, path::Path};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_GRANTS: usize = 16;

pub(super) struct Grant {
    handle: blake3::Hash,
    expires: u64,
    rows: u64,
    // Retain the snapshot identity for the host's authorization check.
    snapshot: [u8; 32],
}

fn rows(bytes: &[u8]) -> Result<u64, Error> {
    if bytes.len() > MAX_BYTES || bytes.contains(&b'\r') || std::str::from_utf8(bytes).is_err() {
        return Err(Error::FactUnavailable);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let records = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let mut count = 0;
    for record in records.split(|b| *b == b'\n') {
        if record.is_empty() {
            return Err(Error::FactUnavailable);
        }
        count += 1;
    }
    Ok(count)
}

impl Session {
    pub fn grant_rows(
        &mut self,
        authority: &Authority,
        root: &File,
        path: &Path,
        digest: &[u8; 32],
        expires: u64,
        now: u64,
    ) -> Result<String, Error> {
        self.authorize(authority)?;
        if expires <= now {
            return Err(Error::Denied);
        }
        self.grants.retain(|grant| grant.expires > now);
        if self.grants.len() >= MAX_GRANTS {
            return Err(Error::Busy);
        }
        let bytes = snapshot(root, path, digest, MAX_BYTES).map_err(|_| Error::FactUnavailable)?;
        let count = rows(&bytes)?;
        let handle = self.handle()?;
        self.grants.push(Grant {
            handle: blake3::Hash::from_hex(&handle).map_err(|_| Error::Unavailable)?,
            expires,
            rows: count,
            snapshot: *digest,
        });
        Ok(handle)
    }

    fn grant_position(&self, handle: &str) -> Result<usize, Error> {
        let key = blake3::Hash::from_hex(handle).map_err(|_| Error::Denied)?;
        self.grants
            .iter()
            .position(|grant| grant.handle == key)
            .ok_or(Error::Denied)
    }

    pub fn revoke_grant(&mut self, authority: &Authority, handle: &str) -> Result<(), Error> {
        self.authorize(authority)?;
        self.grants.remove(self.grant_position(handle)?);
        Ok(())
    }

    pub fn input(
        &self,
        authority: &Authority,
        handle: Option<&str>,
        now: u64,
    ) -> Result<Vec<u8>, Error> {
        self.authorize(authority)?;
        let Some(handle) = handle else {
            return Ok(Vec::new());
        };
        let grant = &self.grants[self.grant_position(handle)?];
        if grant.expires <= now {
            return Err(Error::Denied);
        }
        Ok(format!("{}\n", grant.rows).into_bytes())
    }

    pub fn grant_snapshot(&self, authority: &Authority, handle: &str) -> Result<[u8; 32], Error> {
        self.authorize(authority)?;
        Ok(self.grants[self.grant_position(handle)?].snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn count_has_one_unambiguous_record_format() {
        for (bytes, count) in [(b"".as_slice(), 0), (b"x", 1), (b"x\n", 1), (b"a\nb", 2)] {
            assert_eq!(rows(bytes), Ok(count));
        }
        for invalid in [b"\n".as_slice(), b"a\n\n", b"a\r\nb", b"\xff", b"a\n\nb"] {
            assert_eq!(rows(invalid), Err(Error::FactUnavailable));
        }
        let bytes = vec![b'x'; MAX_BYTES + 1];
        assert_eq!(rows(&bytes[..MAX_BYTES - 1]), Ok(1));
        assert_eq!(rows(&bytes[..MAX_BYTES]), Ok(1));
        assert_eq!(rows(&bytes), Err(Error::FactUnavailable));
    }

    #[test]
    fn approved_counts_survive_source_loss_and_revoke_independently() {
        let dir = std::env::temp_dir().join(format!("veil-facts-{}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let name = Path::new("sealed");
        let auth = Authority {
            recipient: 7,
            project: "project".into(),
            runtime: [1; 32],
            generation: 1,
        };
        let mut session = Session::new(auth.clone()).unwrap();
        let script = session
            .stage(&auth, "read -r n; printf 'Rows: %s\\n' \"$n\"".into())
            .unwrap();
        let pin = session.pin(&auth, &script).unwrap();
        let bytes = "private-canary\n".repeat(42);
        fs::write(dir.join(name), &bytes).unwrap();
        let digest = *blake3::hash(bytes.as_bytes()).as_bytes();
        let first = session
            .grant_rows(&auth, &root, name, &digest, 100, 10)
            .unwrap();
        let second = session
            .grant_rows(&auth, &root, name, &digest, 200, 10)
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(session.grant_snapshot(&auth, &first), Ok(digest));
        fs::write(dir.join(name), "different").unwrap();
        assert_eq!(
            session.grant_rows(&auth, &root, name, &digest, 100, 10),
            Err(Error::FactUnavailable)
        );
        fs::rename(dir.join(name), dir.join("away")).unwrap();
        assert_eq!(session.input(&auth, None, 11).unwrap(), b"");
        assert_eq!(session.input(&auth, Some(&first), 99).unwrap(), b"42\n");
        assert_eq!(session.input(&auth, Some(&first), 100), Err(Error::Denied));
        assert_eq!(session.input(&auth, Some(&second), 100).unwrap(), b"42\n");
        let mut foreign = auth.clone();
        foreign.recipient += 1;
        assert_eq!(
            session.input(&foreign, Some(&second), 11),
            Err(Error::Denied)
        );
        assert_eq!(
            Session::new(auth.clone())
                .unwrap()
                .input(&auth, Some(&second), 11),
            Err(Error::Denied)
        );
        assert_eq!(session.input(&auth, Some(&script), 11), Err(Error::Denied));
        session.revoke_grant(&auth, &first).unwrap();
        assert_eq!(session.input(&auth, Some(&first), 12), Err(Error::Denied));
        assert_eq!(session.input(&auth, Some(&second), 12).unwrap(), b"42\n");
        assert_eq!(session.release(&auth, &pin), Ok(()));
        session.close();
        assert_eq!(session.input(&auth, Some(&second), 12), Err(Error::Denied));
    }

    #[test]
    fn recipient_cannot_supply_a_filter_or_forge_a_grant() {
        use crate::runner::session::{Request, Role, decode};
        assert!(
            decode::<Request>(br#"{"op":"run_v1","script":"s","input":"g","filter":"x"}"#).is_err()
        );
        let request = Request::Grant {
            snapshot: "one".to_owned(),
            expires_unix: 123,
        };
        assert_eq!(request.check_role(Role::Recipient), Err(Error::Denied));
    }
}
