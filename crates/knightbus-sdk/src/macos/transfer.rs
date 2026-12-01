//! Private installation snapshots with cross-process liveness and narrow cleanup.
use crate::core::{Error, Result};
use knightbus_transport::security::{self, Store};
use rustix::fs::{self as native, AtFlags, Dir, FlockOperation, Mode, OFlags};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const PREFIX: &str = "knightbus-identity-";
const LOCK: &str = ".transfer-lock";
const RECORDS: &str = "identity";
const MARKER: &[u8] = b"KnightBus installation snapshot v1\n";
const PRIVATE_DIRECTORY: u32 = 0o700;
const PRIVATE_FILE: u32 = 0o600;
const OTHER_ACCESS: u32 = 0o077;
const MAX_RECORDS: usize = security::MAX_PEERS + 2; // Identity and certificate plus enrolled peers.
const ENVELOPE_ENTRIES: usize = 2; // Liveness marker and the snapshot directory.
const MAX_EPOCH_HEX_DIGITS: usize = size_of::<u64>() * 2;

/// Short-lived owner-only credentials. The GUI and root reader hold shared locks;
/// restart cleanup requires an exclusive lock and cannot race a live installer.
pub struct IdentityTransfer {
    root: PathBuf,
    path: PathBuf,
    lock: File,
}
impl IdentityTransfer {
    /// Check login-session access before stopping the previous service.
    pub fn check_access(source: &Path, expected: &str) -> Result<()> {
        if Store::open(source)?.identity()?.peer() != security::parse_fingerprint(expected)? {
            return Err(Error::Denied);
        }
        Ok(())
    }
    /// Snapshot after shutdown so the last accepted pairing is included.
    pub fn prepare(source: &Path, expected: &str) -> Result<Self> {
        Self::prepare_in(source, expected, &std::env::temp_dir())
    }
    fn prepare_in(source: &Path, expected: &str, parent: &Path) -> Result<Self> {
        let expected = security::parse_fingerprint(expected)?;
        let store = Store::open(source)?;
        let root = parent.join(format!("{PREFIX}{:x}", security::epoch()?));
        fs::DirBuilder::new()
            .mode(PRIVATE_DIRECTORY)
            .create(&root)
            .map_err(|_| Error::Denied)?;
        let path = root.join(RECORDS);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE)
            .open(root.join(LOCK))
            .map_err(|_| Error::Denied)?;
        // Lock before publishing the marker: cleanup never recognizes an unlocked
        // partially initialized envelope containing private credentials.
        native::flock(&lock, FlockOperation::LockShared).map_err(|_| Error::Unavailable)?;
        let transfer = Self { root, path, lock };
        (&transfer.lock)
            .write_all(MARKER)
            .map_err(|_| Error::Unavailable)?;
        store.snapshot_for_install(transfer.path(), expected)?;
        Ok(transfer)
    }
    /// Private key material never appears in command arguments.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Recover only marked, owner-created snapshots whose GUI and installer have
    /// both exited. Legacy unmarked directories and unrelated entries are untouched.
    pub fn cleanup_stale() -> Result<()> {
        cleanup_in(&std::env::temp_dir())
    }
}
impl Drop for IdentityTransfer {
    fn drop(&mut self) {
        if native::flock(&self.lock, FlockOperation::NonBlockingLockExclusive).is_ok() {
            let _ = remove_envelope(&self.root, rustix::process::getuid().as_raw());
        }
    }
}

/// Validated installer source; its shared lock excludes crash cleanup until the
/// copied credentials have been verified. Root removes records through this FD,
/// never by recursively deleting a caller-controlled path.
pub struct TransferSource {
    directory: File,
    _lock: File,
    owner: u32,
}
impl TransferSource {
    /// Open only the marked snapshot format from the specified installing UID.
    pub fn open(path: &Path, owner: u32) -> Result<Self> {
        if path.file_name().and_then(|n| n.to_str()) != Some(RECORDS) {
            return Err(Error::Denied);
        }
        let root = path.parent().ok_or(Error::Denied)?;
        let parent = directory(root, owner)?;
        let lock = lock(&parent, owner, FlockOperation::NonBlockingLockShared)?;
        let directory = directory_at(&parent, RECORDS, owner)?;
        Ok(Self {
            directory,
            _lock: lock,
            owner,
        })
    }
    /// Opened directory, immune to replacement of the caller's path.
    pub fn directory(&self) -> &File {
        &self.directory
    }
    /// Remove only validated snapshot records immediately after a verified copy.
    pub fn remove_records(&self) -> Result<()> {
        remove_records(&self.directory, self.owner)
    }
}

fn check_directory(file: File, owner: u32) -> Result<File> {
    let meta = file.metadata().map_err(|_| Error::Denied)?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & OTHER_ACCESS != 0 {
        return Err(Error::Denied);
    }
    Ok(file)
}
fn directory(path: &Path, owner: u32) -> Result<File> {
    if !path.is_absolute() {
        return Err(Error::Denied);
    }
    let fd = native::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::Denied)?;
    check_directory(File::from(fd), owner)
}
fn directory_at(parent: &File, name: &str, owner: u32) -> Result<File> {
    let fd = native::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::Denied)?;
    check_directory(File::from(fd), owner)
}
fn record(parent: &File, name: &str, owner: u32) -> Result<File> {
    let fd = native::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::Denied)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| Error::Denied)?;
    if !meta.is_file()
        || meta.uid() != owner
        || meta.mode() & OTHER_ACCESS != 0
        || meta.nlink() != 1
    {
        return Err(Error::Denied);
    }
    Ok(file)
}
fn lock(parent: &File, owner: u32, operation: FlockOperation) -> Result<File> {
    let mut file = record(parent, LOCK, owner)?;
    native::flock(&file, operation).map_err(|_| Error::Unavailable)?;
    let mut marker = Vec::new();
    (&mut file)
        .take(MARKER.len() as u64 + 1)
        .read_to_end(&mut marker)
        .map_err(|_| Error::Denied)?;
    if marker != MARKER {
        return Err(Error::Denied);
    }
    Ok(file)
}
fn names(parent: &File, limit: usize) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for entry in Dir::read_from(parent).map_err(|_| Error::Denied)? {
        let entry = entry.map_err(|_| Error::Denied)?;
        let name = entry.file_name().to_str().map_err(|_| Error::Denied)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if result.len() == limit {
            return Err(Error::Exhausted);
        }
        result.push(name.into());
    }
    Ok(result)
}
fn remove_records(parent: &File, owner: u32) -> Result<()> {
    let records = names(parent, MAX_RECORDS)?;
    // Validate every name and object before deleting anything. unlinkat never
    // follows a symlink if the same account replaces a record after validation.
    for name in &records {
        if name != "identity.bin" && name != "certificate.der" {
            security::parse_fingerprint(name.strip_prefix("peer-").ok_or(Error::Denied)?)?;
        }
        record(parent, name, owner)?;
    }
    for name in records {
        native::unlinkat(parent, name.as_str(), AtFlags::empty()).map_err(|_| Error::Denied)?;
    }
    Ok(())
}
fn remove_envelope(path: &Path, owner: u32) -> Result<()> {
    let parent = directory(path, owner)?;
    let entries = names(&parent, ENVELOPE_ENTRIES)?;
    if entries.iter().any(|name| name != LOCK && name != RECORDS) {
        return Err(Error::Denied);
    }
    if entries.iter().any(|name| name == RECORDS) {
        let records = directory_at(&parent, RECORDS, owner)?;
        remove_records(&records, owner)?;
        native::unlinkat(&parent, RECORDS, AtFlags::REMOVEDIR).map_err(|_| Error::Denied)?;
    }
    native::unlinkat(&parent, LOCK, AtFlags::empty()).map_err(|_| Error::Denied)?;
    // This is called only as the owning GUI account, never by the root installer.
    fs::remove_dir(path).map_err(|_| Error::Denied)
}
fn cleanup_in(parent: &Path) -> Result<()> {
    let owner = rustix::process::getuid().as_raw();
    for entry in fs::read_dir(parent).map_err(|_| Error::Unavailable)? {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(PREFIX)) else {
            continue;
        };
        if suffix.is_empty()
            || suffix.len() > MAX_EPOCH_HEX_DIGITS
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let path = entry.path();
        let Ok(parent) = directory(&path, owner) else {
            continue;
        };
        let Ok(_lock) = lock(&parent, owner, FlockOperation::NonBlockingLockExclusive) else {
            continue;
        };
        let _ = remove_envelope(&path, owner);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Fixture {
        root: PathBuf,
        source: PathBuf,
        fingerprint: String,
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("kb-transfer-{:x}", security::epoch().unwrap()));
            fs::create_dir(&root).unwrap();
            let source = root.join("source");
            let fingerprint = security::display_fingerprint(Store::initialize(&source).unwrap());
            Self {
                root,
                source,
                fingerprint,
            }
        }
        fn transfer(&self) -> IdentityTransfer {
            IdentityTransfer::prepare_in(&self.source, &self.fingerprint, &self.root).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn active_gui_and_installer_exclude_cleanup() {
        let fixture = Fixture::new();
        let transfer = fixture.transfer();
        let root = transfer.root.clone();
        let source =
            TransferSource::open(transfer.path(), rustix::process::getuid().as_raw()).unwrap();
        assert!(
            TransferSource::open(transfer.path(), rustix::process::getuid().as_raw() + 1).is_err()
        );
        cleanup_in(&fixture.root).unwrap();
        assert!(transfer.path().join("identity.bin").exists());
        // GUI exit while an installer is reading must not remove its source.
        drop(transfer);
        cleanup_in(&fixture.root).unwrap();
        assert!(root.join(RECORDS).join("identity.bin").exists());
        source.remove_records().unwrap();
        assert!(!root.join(RECORDS).join("identity.bin").exists());
        drop(source);
        cleanup_in(&fixture.root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn failed_snapshot_preparation_removes_its_envelope() {
        let fixture = Fixture::new();
        let other = fixture.root.join("other");
        let other_fingerprint = security::display_fingerprint(Store::initialize(&other).unwrap());
        assert!(matches!(
            IdentityTransfer::prepare_in(&fixture.source, &other_fingerprint, &fixture.root),
            Err(Error::Denied)
        ));
        assert!(fs::read_dir(&fixture.root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .starts_with(PREFIX)
        }));
    }

    #[test]
    fn abrupt_exit_snapshot_is_removed_on_restart() {
        const CHILD_ENV: &str = "KNIGHTBUS_SNAPSHOT_CRASH_TEST";
        if let Some(root) = std::env::var_os(CHILD_ENV) {
            let root = PathBuf::from(root);
            let source = root.join("source");
            let fingerprint = security::display_fingerprint(
                Store::open(&source).unwrap().identity().unwrap().peer(),
            );
            let transfer = IdentityTransfer::prepare_in(&source, &fingerprint, &root).unwrap();
            fs::write(root.join("snapshot-path"), transfer.root.to_str().unwrap()).unwrap();
            std::process::exit(0); // Deliberately bypass Drop, as in an app crash.
        }
        let fixture = Fixture::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "macos::transfer::tests::abrupt_exit_snapshot_is_removed_on_restart",
            ])
            .env(CHILD_ENV, &fixture.root)
            .status()
            .unwrap();
        assert!(status.success());
        let path = PathBuf::from(fs::read_to_string(fixture.root.join("snapshot-path")).unwrap());
        assert!(path.join(RECORDS).join("identity.bin").exists());
        cleanup_in(&fixture.root).unwrap();
        assert!(!path.exists());
        assert!(fixture.source.join("identity.bin").exists());
    }

    #[test]
    fn cleanup_rejects_links_extra_records_and_unmarked_directories() {
        let fixture = Fixture::new();
        let transfer = fixture.transfer();
        let root = transfer.root.clone();
        let credential = transfer.path().join("identity.bin");
        fs::remove_file(&credential).unwrap();
        symlink(fixture.source.join("identity.bin"), &credential).unwrap();
        drop(transfer); // Validation fails before deleting any records.
        cleanup_in(&fixture.root).unwrap();
        assert!(
            credential
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(root.join(RECORDS).join("certificate.der").exists());
        let linked = fixture.root.join(format!("{PREFIX}1"));
        symlink(&root, &linked).unwrap();
        let unrelated = fixture.root.join(format!("{PREFIX}2"));
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("keep"), b"unrelated").unwrap();
        let extra = fixture.transfer();
        let extra_root = extra.root.clone();
        fs::write(extra.path().join("unrelated"), b"keep").unwrap();
        drop(extra);
        cleanup_in(&fixture.root).unwrap();
        assert!(linked.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(unrelated.join("keep").exists());
        assert!(extra_root.join(RECORDS).join("identity.bin").exists());
        assert!(fixture.source.join("identity.bin").exists());
    }
}
