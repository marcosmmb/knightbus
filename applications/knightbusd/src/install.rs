//! Explicit macOS administrator installation. Only the daemon is privileged.
use knightbus_sdk::{
    core::{Error, Result},
    ipc::private::Directory,
    macos::{
        DAEMON_FILE, ENDPOINT_DIR, Helper, IDENTITY_DIR, LAUNCHER_FILE, LEGACY_LAUNCHD_LABEL,
        LEGACY_LAUNCHD_PLIST, OWNER_FILE, PROGRAM_DIR, STATE_DIR,
    },
};
use knightbus_transport::security::{self, Store};
use rustix::fs::{Mode, OFlags};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
};

const ROOT_UID: u32 = 0;
const PRIVATE_MODE: u32 = 0o700;
const PROGRAM_MODE: u32 = 0o755;
const LAUNCHER_MODE: u32 = 0o4755;
const PRIVATE_FILE_MODE: u32 = 0o600;
const MAX_UID_BYTES: u64 = 10;
const NON_OWNER_WRITE: u32 = 0o022;
const NON_OWNER_ACCESS: u32 = 0o077;
const IDENTITY_RECORDS: usize = 2;
const MAX_STATE_FILE: usize = size_of::<u32>() + security::MAX_CREDENTIAL_BYTES * 2;

/// Headless entry point: resolve account-protected credentials before sudo,
/// then use the same signed, private staging and installer as the desktop.
pub(super) fn setup_from_terminal(source: &Path) -> Result<()> {
    knightbus_sdk::ipc::process::require_unprivileged()?;
    // An interrupted sudo prompt can leave an unlocked credential snapshot.
    knightbus_sdk::macos::IdentityTransfer::cleanup_stale()?;
    // Installation never implicitly stops an existing service or its devices.
    match knightbus_sdk::connect_local(Path::new(knightbus_sdk::SYSTEM_ENDPOINT)) {
        Ok(_) => return Err(Error::State),
        Err(Error::Unavailable) => {}
        Err(error) => return Err(error),
    }
    let daemon = std::env::current_exe().map_err(|_| Error::Unavailable)?;
    knightbus_sdk::macos::verify_helper(&daemon, Helper::Daemon)?;
    knightbus_sdk::macos::verify_helper(
        &daemon.with_file_name("knightbus-launcher"),
        Helper::Launcher,
    )?;
    let fingerprint = security::display_fingerprint(Store::open(source)?.identity()?.peer());
    let transfer = knightbus_sdk::macos::IdentityTransfer::prepare(source, &fingerprint)?;
    let command = knightbus_sdk::macos::installation_command(
        &daemon,
        &[
            "--install-desktop-service".into(),
            rustix::process::getuid().as_raw().to_string(),
            transfer.path().to_str().ok_or(Error::Invalid)?.into(),
            fingerprint,
        ],
    )?;
    let status = Command::new("/usr/bin/sudo")
        .args(["/bin/sh", "-c", &command])
        .status()
        .map_err(|_| Error::Unavailable)?;
    if !status.success() {
        return Err(Error::Denied);
    }
    println!(
        "Native service installed. Start the signed launcher from your login session: {LAUNCHER_FILE}"
    );
    Ok(())
}

fn protected_directory(path: &Path, mode: u32) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|_| Error::Denied)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error::Unavailable),
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Denied)?;
    if !metadata.is_dir() || metadata.uid() != ROOT_UID || metadata.mode() & NON_OWNER_WRITE != 0 {
        return Err(Error::Denied);
    }
    Ok(())
}
fn snapshot(source: &Path, uid: u32, target: &Path, expected: &str) -> Result<()> {
    // Desktop resolves protected credentials under the installing account and
    // passes IdentityTransfer's private snapshot. Never copy a user-Keychain
    // reference into root state: the helper cannot open that account's key.
    let source = knightbus_sdk::macos::TransferSource::open(source, uid)?;
    let handle = source.directory();
    let directory = Directory::open(target)?;
    let mut count = 0;
    for entry in rustix::fs::Dir::read_from(handle).map_err(|_| Error::Denied)? {
        let entry = entry.map_err(|_| Error::Denied)?;
        let name = entry.file_name().to_str().map_err(|_| Error::Invalid)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let index = count;
        count += 1;
        if index >= security::MAX_PEERS + IDENTITY_RECORDS {
            return Err(Error::Exhausted);
        }
        if name != "identity.bin" && name != "certificate.der" {
            security::parse_fingerprint(name.strip_prefix("peer-").ok_or(Error::Invalid)?)?;
        }
        let file = File::from(
            rustix::fs::openat(
                handle,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::Denied)?,
        );
        let metadata = file.metadata().map_err(|_| Error::Denied)?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & NON_OWNER_ACCESS != 0
            || metadata.len() > MAX_STATE_FILE as u64
        {
            return Err(Error::Denied);
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(MAX_STATE_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        if bytes.len() > MAX_STATE_FILE {
            return Err(Error::Exhausted);
        }
        directory.create(name, &bytes)?;
    }
    let store = Store::open(target)?;
    if security::display_fingerprint(store.identity()?.peer()) != expected {
        return Err(Error::Denied);
    }
    store.peers()?;
    source.remove_records()?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| Error::Denied)?;
    file.write_all(bytes).map_err(|_| Error::Unavailable)?;
    file.sync_all().map_err(|_| Error::Unavailable)
}

pub(super) fn install(uid: u32, source: &Path, expected: &str) -> Result<()> {
    if !rustix::process::geteuid().is_root() || uid == ROOT_UID || !source.is_absolute() {
        return Err(Error::Denied);
    }
    security::parse_fingerprint(expected)?;
    let source_program = std::env::current_exe().map_err(|_| Error::Unavailable)?;
    knightbus_sdk::macos::verify_helper(&source_program, Helper::Daemon)?;
    knightbus_sdk::macos::verify_helper(
        &source_program.with_file_name("knightbus-launcher"),
        Helper::Launcher,
    )?;
    protected_directory(Path::new(PROGRAM_DIR), PROGRAM_MODE)?;
    protected_directory(Path::new(STATE_DIR), PRIVATE_MODE)?;
    let _guard = super::supervisor::installation_guard(uid)?;
    if !Path::new(ENDPOINT_DIR).exists() {
        protected_directory(Path::new(ENDPOINT_DIR), PROGRAM_MODE)?;
    }
    let identity = Path::new(IDENTITY_DIR);
    if identity.exists() {
        if installed_fingerprint(identity, uid)? != expected {
            return Err(Error::Denied);
        }
    } else {
        let staging = Path::new(STATE_DIR).join(format!("identity-install-{}", std::process::id()));
        let result = snapshot(source, uid, &staging, expected)
            .and_then(|()| fs::rename(&staging, identity).map_err(|_| Error::Unavailable));
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result?;
    }
    install_program(
        &source_program,
        Path::new(DAEMON_FILE),
        PROGRAM_MODE,
        Helper::Daemon,
    )?;
    install_program(
        &source_program.with_file_name("knightbus-launcher"),
        Path::new(LAUNCHER_FILE),
        LAUNCHER_MODE,
        Helper::Launcher,
    )?;
    if Command::new("/bin/launchctl")
        .args(["print", LEGACY_LAUNCHD_LABEL])
        .output()
        .map_err(|_| Error::Unavailable)?
        .status
        .success()
        && !Command::new("/bin/launchctl")
            .args(["bootout", LEGACY_LAUNCHD_LABEL])
            .status()
            .map_err(|_| Error::Unavailable)?
            .success()
    {
        return Err(Error::State);
    }
    // A system launch daemon loses the app's user-session privacy identity.
    // Retire the legacy registration before starting the app-authorized helper.
    match fs::remove_file(LEGACY_LAUNCHD_PLIST) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Denied),
    }
    let owner_staging =
        Path::new(STATE_DIR).join(format!("desktop-user-install-{}", std::process::id()));
    let result = write_new(
        &owner_staging,
        uid.to_string().as_bytes(),
        PRIVATE_FILE_MODE,
    )
    .and_then(|()| fs::rename(&owner_staging, OWNER_FILE).map_err(|_| Error::Unavailable));
    if result.is_err() {
        let _ = fs::remove_file(&owner_staging);
    }
    result?;
    Ok(())
}

pub(super) fn restart(uid: u32) -> Result<()> {
    if !rustix::process::geteuid().is_root() || uid == ROOT_UID {
        return Err(Error::Denied);
    }
    let owner = File::from(
        rustix::fs::open(
            OWNER_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Denied)?,
    );
    let metadata = owner.metadata().map_err(|_| Error::Denied)?;
    if !metadata.is_file()
        || metadata.uid() != ROOT_UID
        || metadata.mode() & NON_OWNER_ACCESS != 0
        || metadata.len() > MAX_UID_BYTES
    {
        return Err(Error::Denied);
    }
    let mut bytes = String::new();
    owner
        .take(MAX_UID_BYTES)
        .read_to_string(&mut bytes)
        .map_err(|_| Error::Denied)?;
    if bytes.parse::<u32>() != Ok(uid) {
        return Err(Error::Denied);
    }
    let state = Path::new(IDENTITY_DIR);
    let fingerprint = installed_fingerprint(state, uid)?;
    install(uid, state, &fingerprint)
}

fn install_program(source: &Path, target: &Path, mode: u32, helper: Helper) -> Result<()> {
    let name = target.file_name().ok_or(Error::Invalid)?.to_string_lossy();
    let staged = Path::new(PROGRAM_DIR).join(format!("{name}-install-{}", std::process::id()));
    // Clean up every unsuccessful staging path, including copy, sync and rename.
    let result = (|| {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PROGRAM_MODE)
            .open(&staged)
            .map_err(|_| Error::Denied)?;
        let mut input = File::open(source).map_err(|_| Error::Unavailable)?;
        std::io::copy(&mut input, &mut output).map_err(|_| Error::Unavailable)?;
        output.sync_all().map_err(|_| Error::Unavailable)?;
        drop(output);
        knightbus_sdk::macos::verify_helper(&staged, helper)?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode))
            .map_err(|_| Error::Denied)?;
        fs::rename(&staged, target).map_err(|_| Error::Unavailable)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

// The installed identity belongs to the worker account after migration. Root
// needs only the bounded public certificate to compare upgrade identity; it
// must never open the user's key store or interpret its private-key reference.
fn installed_fingerprint(state: &Path, uid: u32) -> Result<String> {
    let directory = File::from(
        rustix::fs::open(
            state,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Denied)?,
    );
    let metadata = directory.metadata().map_err(|_| Error::Denied)?;
    if ![ROOT_UID, uid].contains(&metadata.uid()) || metadata.mode() & NON_OWNER_ACCESS != 0 {
        return Err(Error::Denied);
    }
    let certificate = File::from(
        rustix::fs::openat(
            &directory,
            "certificate.der",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Error::Denied)?,
    );
    let file = certificate.metadata().map_err(|_| Error::Denied)?;
    if !file.is_file()
        || file.uid() != metadata.uid()
        || file.nlink() != 1
        || file.mode() & NON_OWNER_ACCESS != 0
        || file.len() > security::MAX_CREDENTIAL_BYTES as u64
    {
        return Err(Error::Denied);
    }
    let mut bytes = Vec::new();
    certificate
        .take(security::MAX_CREDENTIAL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Denied)?;
    if bytes.is_empty() || bytes.len() > security::MAX_CREDENTIAL_BYTES {
        return Err(Error::Denied);
    }
    Ok(security::display_fingerprint(security::fingerprint(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_retry_removes_interrupted_transfer_before_setup_fails() {
        const CHILD: &str = "KNIGHTBUS_TEST_TERMINAL_RETRY";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = std::path::PathBuf::from(root);
            let marker = root.join("snapshot-path");
            if !marker.exists() {
                let source = root.join("source");
                let fingerprint =
                    security::display_fingerprint(Store::initialize(&source).unwrap());
                let transfer =
                    knightbus_sdk::macos::IdentityTransfer::prepare(&source, &fingerprint).unwrap();
                fs::write(marker, transfer.path().to_str().unwrap()).unwrap();
                std::process::exit(0); // Skip Drop to simulate interrupted authorization.
            }
            assert!(setup_from_terminal(&root.join("missing")).is_err());
            return;
        }
        let root = std::env::temp_dir().join(format!("kb-retry-{:x}", security::epoch().unwrap()));
        fs::create_dir(&root).unwrap();
        let retry = || {
            assert!(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "install::tests::terminal_retry_removes_interrupted_transfer_before_setup_fails"])
                .env(CHILD, &root)
                .env("TMPDIR", &root)
                .status()
                .unwrap()
                .success());
        };
        retry();
        let path =
            std::path::PathBuf::from(fs::read_to_string(root.join("snapshot-path")).unwrap());
        assert!(path.join("identity.bin").exists());
        retry();
        assert!(!path.exists());
        assert!(root.join("source/identity.bin").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn migration_preserves_identity_and_peers_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let parent = std::env::temp_dir().join(format!(
            "knightbus-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&parent).unwrap();
        let source = parent.join("source");
        let peer_dir = parent.join("peer");
        let fingerprint = security::display_fingerprint(Store::initialize(&source).unwrap());
        Store::initialize(&peer_dir).unwrap();
        let peer = Store::open(&peer_dir).unwrap().identity().unwrap();
        Store::open(&source)
            .unwrap()
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let target = parent.join("target");
        let transfer =
            knightbus_sdk::macos::IdentityTransfer::prepare(&source, &fingerprint).unwrap();
        let transfer_path = transfer.path().to_owned();
        let wrong = parent.join("wrong-identity");
        assert_eq!(
            snapshot(
                transfer.path(),
                uid,
                &wrong,
                &security::display_fingerprint(peer.peer())
            ),
            Err(Error::Denied)
        );
        assert!(transfer.path().join("identity.bin").exists());
        snapshot(transfer.path(), uid, &target, &fingerprint).unwrap();
        assert!(!transfer.path().join("identity.bin").exists());
        drop(transfer);
        assert!(!transfer_path.exists());
        let copied = Store::open(&target).unwrap();
        assert_eq!(
            security::display_fingerprint(copied.identity().unwrap().peer()),
            fingerprint
        );
        assert!(copied.peers().unwrap().contains(peer.peer()));
        assert_eq!(
            fs::read(source.join("identity.bin")).unwrap(),
            fs::read(target.join("identity.bin")).unwrap()
        );
        assert_eq!(installed_fingerprint(&source, uid).unwrap(), fingerprint);
        fs::remove_file(source.join("certificate.der")).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .args(["-m", "600"])
                .arg(source.join("certificate.der"))
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(installed_fingerprint(&source, uid), Err(Error::Denied));
        fs::remove_file(source.join("certificate.der")).unwrap();
        symlink(
            peer_dir.join("certificate.der"),
            source.join("certificate.der"),
        )
        .unwrap();
        assert_eq!(
            snapshot(&source, uid, &parent.join("refused"), &fingerprint),
            Err(Error::Denied)
        );
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn installer_rejects_invalid_authority_before_writing() {
        assert_eq!(
            install(ROOT_UID, Path::new("relative"), "invalid"),
            Err(Error::Denied)
        );
    }
}
