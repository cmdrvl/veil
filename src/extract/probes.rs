//! Charge actual filesystem attempts, even when a missing path is expected.
//! The scope is one synchronous script inspection. Inline and public path
//! resolution outside it have no file budget. A failed probe must also leave
//! an opaque tail, since callers normally interpret errors as missing files.

use std::cell::RefCell;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::decompose::FileBudget;

thread_local! {
    static ACTIVE: RefCell<Option<Rc<FileBudget>>> = const { RefCell::new(None) };
}

pub(super) fn within<T>(budget: Rc<FileBudget>, inspect: impl FnOnce() -> T) -> T {
    struct Restore(Option<Rc<FileBudget>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ACTIVE.with(|active| active.replace(self.0.take()));
        }
    }
    let _restore = Restore(ACTIVE.with(|active| active.replace(Some(budget))));
    inspect()
}

fn charge() -> io::Result<()> {
    ACTIVE.with(|active| {
        if active
            .borrow()
            .as_ref()
            .is_none_or(|budget| budget.probes(1))
        {
            Ok(())
        } else {
            Err(io::Error::other("script_probes"))
        }
    })
}

pub(super) fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    charge()?;
    fs::canonicalize(path)
}

pub(super) fn metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    charge()?;
    fs::metadata(path)
}

pub(super) fn symlink_metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    charge()?;
    fs::symlink_metadata(path)
}

pub(super) fn read_link(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    charge()?;
    fs::read_link(path)
}

pub(super) fn open(path: impl AsRef<Path>) -> io::Result<File> {
    charge()?;
    File::open(path)
}

#[test]
fn failed_attempts_count_and_scope_ends_at_return() {
    let budget = Rc::new(FileBudget::default());
    within(budget.clone(), || {
        for _ in 0..16_384 {
            assert_eq!(metadata("").unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        assert_eq!(metadata("").unwrap_err().kind(), io::ErrorKind::Other);
        assert!(budget.probes_exhausted());
        assert!(canonicalize(".").is_err());
    });
    assert!(canonicalize(".").is_ok());
}
