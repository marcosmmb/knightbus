//! Elevated startup owns only native workers and their private process channel.
use knightbus_sdk::core::{Error, Result};
#[cfg(any(target_os = "macos", windows))]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::{path::Path, process::Stdio};

const NETWORK_WORKER: &str = "--network-worker";

#[cfg(any(target_os = "macos", windows))]
pub(super) fn worker_arguments(arguments: &[String]) -> Vec<String> {
    let mut result = vec![NETWORK_WORKER.into(), std::process::id().to_string()];
    result.extend_from_slice(arguments);
    result
}
#[cfg(any(target_os = "macos", windows))]
fn diagnostics(mut input: impl Read + Send + 'static) -> Result<()> {
    std::thread::Builder::new()
        .name("worker-diagnostics".into())
        .spawn(move || {
            use std::io::Write;
            const DIAGNOSTIC_BUFFER_BYTES: usize = 4096;
            let mut buffer = [0; DIAGNOSTIC_BUFFER_BYTES];
            loop {
                // Never retain stderr's lock while waiting for a worker pipe.
                let length = match input.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(length) => length,
                };
                if std::io::stderr().write_all(&buffer[..length]).is_err() {
                    break;
                }
            }
        })
        .map_err(|_| Error::Unavailable)?;
    Ok(())
}
#[cfg(any(target_os = "macos", windows))]
fn stop_signal() -> Result<knightbus_broker::server::Stop> {
    let stop = knightbus_broker::server::Stop::default();
    let signal = stop.clone();
    ctrlc::set_handler(move || signal.cancel()).map_err(|_| Error::Unavailable)?;
    Ok(stop)
}

#[cfg(target_os = "macos")]
pub(super) fn desktop(uid: u32, app_context: bool) -> Result<()> {
    use knightbus_sdk::macos::*;
    use std::os::unix::process::CommandExt;
    if !rustix::process::geteuid().is_root() || uid == 0 {
        return Err(Error::Denied);
    }
    let mut prepared = macos::prepare(uid)?;
    // Resolve only the already installed numeric account, using a fixed OS tool.
    let group = std::process::Command::new("/usr/bin/id")
        .args(["-g", &uid.to_string()])
        .env_clear()
        .output()
        .map_err(|_| Error::Unavailable)?;
    if !group.status.success() {
        return Err(Error::Denied);
    }
    let gid: u32 = std::str::from_utf8(&group.stdout)
        .map_err(|_| Error::Invalid)?
        .trim()
        .parse()
        .map_err(|_| Error::Invalid)?;
    if gid == 0 {
        return Err(Error::Denied);
    }
    let arguments = vec![
        if app_context {
            "--desktop-worker"
        } else {
            "--desktop"
        }
        .into(),
        IDENTITY_DIR.into(),
        prepared.endpoint.to_string_lossy().into_owned(),
    ];
    let mut child = std::process::Command::new(DAEMON_FILE)
        .args(worker_arguments(&arguments))
        .env_clear()
        .current_dir("/")
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Denied)?;
    // CommandExt::uid also removes supplementary groups before exec. No native
    // runtime, controller, store or network socket exists in the parent yet.
    let mut endpoint = None;
    let result = (|| {
        diagnostics(child.stderr.take().ok_or(Error::Internal)?)?;
        knightbus_broker::server::serve_supervised(
            child.stdout.take().ok_or(Error::Internal)?,
            child.stdin.take().ok_or(Error::Internal)?,
            stop_signal()?,
            |identity| {
                endpoint = identity;
                let _ = child.kill();
            },
        )
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    child.wait().map_err(|_| Error::Unavailable)?;
    prepared.cleanup(endpoint)?;
    result
}

#[cfg(target_os = "macos")]
pub(super) fn installation_guard(uid: u32) -> Result<std::fs::File> {
    macos::installation_guard(uid)
}

#[cfg(windows)]
pub(super) fn windows(arguments: &[String]) -> Result<()> {
    let _guard = knightbus_sdk::ipc::process::broker_guard()?;
    let executable = std::env::current_exe().map_err(|_| Error::Unavailable)?;
    let mut child = knightbus_sdk::ipc::process::spawn(&executable, &worker_arguments(arguments))?;
    let result = (|| {
        diagnostics(child.stderr.take().ok_or(Error::Internal)?)?;
        knightbus_broker::server::serve_supervised(
            child.stdout.take().ok_or(Error::Internal)?,
            child.stdin.take().ok_or(Error::Internal)?,
            stop_signal()?,
            |_| {
                let _ = child.kill();
            },
        )
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    child.wait()?;
    result
}

pub(super) fn initialize(arguments: &mut Vec<String>) -> Result<bool> {
    if arguments.first().is_none_or(|arg| arg != NETWORK_WORKER) {
        return Ok(false);
    }
    knightbus_sdk::ipc::process::require_unprivileged()?;
    let pid = arguments
        .get(1)
        .ok_or(Error::Invalid)?
        .parse()
        .map_err(|_| Error::Invalid)?;
    if pid == 0 || pid == std::process::id() {
        return Err(Error::Invalid);
    }
    arguments.drain(..2);
    knightbus_broker::client::initialize(std::io::stdin(), std::io::stdout(), pid)?;
    Ok(true)
}

pub(super) fn retire_worker(error: Option<Error>) -> Result<()> {
    let Some(client) = knightbus_broker::client::inherited() else {
        return Ok(());
    };
    client.shutdown_with_result(error)?;
    while !client.retired() {
        if client.failed() {
            return Err(Error::Cleanup);
        }
        std::thread::sleep(knightbus_sdk::CONTROL_POLL_INTERVAL);
    }
    Ok(())
}

pub(super) fn bound_endpoint(path: &std::path::Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(client) = knightbus_broker::client::inherited() {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
        client.bound(metadata.dev(), metadata.ino())?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use knightbus_sdk::macos::*;
    use rustix::fs::{self as native, FlockOperation, Mode, OFlags};
    use std::{
        fs::{File, OpenOptions},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    const PRIVATE_DIRECTORY: u16 = 0o700;
    const PUBLIC_DIRECTORY: u16 = 0o755;
    const WORKER_PREFIX: &str = "worker-";
    const EPOCH_HEX_DIGITS: usize = size_of::<u64>() * 2;
    const TRAVERSE_DIRECTORY: u16 = 0o711;
    const PRIVATE_FILE: u32 = 0o600;
    const NON_OWNER_ACCESS: u32 = 0o077;
    const MAX_RECORDS: usize = knightbus_transport::security::MAX_PEERS + 8;
    const LOCK: &str = "/var/db/knightbus/native.lock";

    fn directory(path: &Path) -> Result<File> {
        native::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|_| Error::Denied)
    }
    pub(super) struct Prepared {
        _lock: File,
        directory: File,
        pub(super) endpoint: std::path::PathBuf,
        uid: u32,
        cleaned: bool,
    }
    impl Prepared {
        pub(super) fn cleanup(
            &mut self,
            identity: Option<knightbus_broker::server::EndpointIdentity>,
        ) -> Result<()> {
            self.cleaned = true;
            let result = cleanup_socket(
                &self.directory,
                std::ffi::OsStr::new("control"),
                self.uid,
                identity,
            );
            let alias = Path::new(CONTROL_ENDPOINT);
            if std::fs::read_link(alias).is_ok_and(|target| target == self.endpoint)
                && std::fs::symlink_metadata(alias)
                    .is_ok_and(|m| m.uid() == 0 && m.file_type().is_symlink())
            {
                std::fs::remove_file(alias).map_err(|_| Error::Unavailable)?;
            }
            // Preserve unexpected contents rather than recursively deleting a
            // directory writable by the worker account.
            let _ = std::fs::remove_dir(self.endpoint.parent().ok_or(Error::Invalid)?);
            result
        }
    }
    impl Drop for Prepared {
        fn drop(&mut self) {
            if !self.cleaned {
                let _ = self.cleanup(None);
            }
        }
    }
    fn cleanup_socket(
        directory: &File,
        name: &std::ffi::OsStr,
        uid: u32,
        identity: Option<knightbus_broker::server::EndpointIdentity>,
    ) -> Result<()> {
        let stat = match native::statat(directory, name, native::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(_) => return Err(Error::Unavailable),
        };
        if stat.st_uid == uid
            && native::FileType::from_raw_mode(stat.st_mode) == native::FileType::Socket
            && identity.is_none_or(|id| id.device == stat.st_dev as u64 && id.inode == stat.st_ino)
        {
            match native::unlinkat(directory, name, native::AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        Ok(())
    }
    #[cfg(test)]
    fn cleanup_endpoint(
        path: &Path,
        uid: u32,
        identity: knightbus_broker::server::EndpointIdentity,
    ) -> Result<()> {
        cleanup_socket(
            &directory(path.parent().ok_or(Error::Invalid)?)?,
            path.file_name().ok_or(Error::Invalid)?,
            uid,
            Some(identity),
        )
    }
    fn acquire_lock() -> Result<File> {
        let parent = directory(Path::new(STATE_DIR))?;
        let metadata = parent.metadata().map_err(|_| Error::Denied)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(Error::Denied);
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(PRIVATE_FILE)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(LOCK)
            .map_err(|_| Error::Denied)?;
        let metadata = lock.metadata().map_err(|_| Error::Denied)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & NON_OWNER_ACCESS != 0
        {
            return Err(Error::Denied);
        }
        native::flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| Error::State)?;
        Ok(lock)
    }
    fn worker_target(target: &Path) -> bool {
        let Some(parent) = target.parent() else {
            return false;
        };
        let Some(name) = parent.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        let Some(epoch) = name.strip_prefix(WORKER_PREFIX) else {
            return false;
        };
        epoch.len() == EPOCH_HEX_DIGITS
            && epoch.bytes().all(|c| c.is_ascii_hexdigit())
            && target == Path::new(ENDPOINT_DIR).join(name).join("control")
    }
    fn endpoint_parent(uid: u32) -> Result<()> {
        match std::fs::create_dir(ENDPOINT_DIR) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Denied),
        }
        let endpoint = directory(Path::new(ENDPOINT_DIR))?;
        let metadata = endpoint.metadata().map_err(|_| Error::Denied)?;
        if ![0, uid].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0 {
            return Err(Error::Denied);
        }
        native::fchown(&endpoint, Some(rustix::process::Uid::ROOT), None)
            .map_err(|_| Error::Denied)?;
        native::fchmod(&endpoint, Mode::from_raw_mode(PUBLIC_DIRECTORY))
            .map_err(|_| Error::Denied)?;
        let alias = Path::new(CONTROL_ENDPOINT);
        match std::fs::symlink_metadata(alias) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(metadata)
                if metadata.uid() == 0
                    && metadata.file_type().is_symlink()
                    && std::fs::read_link(alias).is_ok_and(|target| worker_target(&target)) =>
            {
                // The lifetime lock proves no preceding native supervisor lives.
                // A legacy direct socket is deliberately not treated as an alias.
                std::fs::remove_file(alias).map_err(|_| Error::Denied)
            }
            _ => Err(Error::State),
        }
    }
    pub(super) fn installation_guard(uid: u32) -> Result<File> {
        let lock = acquire_lock()?;
        endpoint_parent(uid)?;
        Ok(lock)
    }
    pub(super) fn prepare(uid: u32) -> Result<Prepared> {
        use std::os::unix::fs::{DirBuilderExt, symlink};
        let lock = installation_guard(uid)?;
        migrate_identity(Path::new(IDENTITY_DIR), uid)?;
        native::fchmod(
            &directory(Path::new(STATE_DIR))?,
            Mode::from_raw_mode(TRAVERSE_DIRECTORY),
        )
        .map_err(|_| Error::Denied)?;
        let path = Path::new(ENDPOINT_DIR).join(format!(
            "{WORKER_PREFIX}{:016x}",
            knightbus_transport::security::epoch()?
        ));
        std::fs::DirBuilder::new()
            .mode(u32::from(PRIVATE_DIRECTORY))
            .create(&path)
            .map_err(|_| Error::Denied)?;
        let directory = directory(&path)?;
        let prepared = Prepared {
            _lock: lock,
            directory,
            endpoint: path.join("control"),
            uid,
            cleaned: false,
        };
        native::fchown(
            &prepared.directory,
            Some(rustix::process::Uid::from_raw(uid)),
            None,
        )
        .map_err(|_| Error::Denied)?;
        symlink(&prepared.endpoint, CONTROL_ENDPOINT).map_err(|_| Error::Denied)?;
        Ok(prepared)
    }
    fn migrate_identity(path: &Path, uid: u32) -> Result<()> {
        let directory = directory(path)?;
        let metadata = directory.metadata().map_err(|_| Error::Denied)?;
        if metadata.mode() & NON_OWNER_ACCESS != 0 {
            return Err(Error::Denied);
        }
        if metadata.uid() == uid {
            return Ok(());
        }
        if metadata.uid() != 0 {
            return Err(Error::Denied);
        }
        // The directory remains root-only until every existing regular record
        // is transferred. Partial migration can resume; no user can race entries.
        let mut count = 0;
        for entry in native::Dir::read_from(&directory).map_err(|_| Error::Denied)? {
            let entry = entry.map_err(|_| Error::Denied)?;
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            count += 1;
            if count > MAX_RECORDS {
                return Err(Error::Exhausted);
            }
            let file = File::from(
                native::openat(
                    &directory,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| Error::Denied)?,
            );
            let metadata = file.metadata().map_err(|_| Error::Denied)?;
            if !metadata.is_file()
                || ![0, uid].contains(&metadata.uid())
                || metadata.nlink() != 1
                || metadata.mode() & NON_OWNER_ACCESS != 0
            {
                return Err(Error::Denied);
            }
            native::fchown(&file, Some(rustix::process::Uid::from_raw(uid)), None)
                .map_err(|_| Error::Denied)?;
        }
        native::fchown(&directory, Some(rustix::process::Uid::from_raw(uid)), None)
            .map_err(|_| Error::Denied)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::{fs::symlink, net::UnixListener};
        fn identity(path: &Path) -> knightbus_broker::server::EndpointIdentity {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            knightbus_broker::server::EndpointIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        }
        #[test]
        fn worker_alias_accepts_only_the_fixed_private_namespace() {
            assert!(worker_target(
                Path::new(ENDPOINT_DIR)
                    .join("worker-0123456789abcdef/control")
                    .as_path()
            ));
            for target in [
                "/tmp/worker-0123456789abcdef/control",
                "/var/run/knightbus/worker-0123456789abcdef/other",
                "/var/run/knightbus/worker-invalid/control",
                "/var/run/knightbus/worker-0123456789abcdef/../control",
                "worker-0123456789abcdef/control",
            ] {
                assert!(!worker_target(Path::new(target)), "{target}");
            }
        }
        #[test]
        fn reaped_worker_socket_is_removed_and_replacements_are_preserved() {
            let root = std::env::temp_dir().join(format!(
                "kb-s4-{}-{}",
                std::process::id(),
                knightbus_transport::security::epoch().unwrap()
            ));
            knightbus_sdk::ipc::private::Directory::open(&root).unwrap();
            let endpoint = root.join("control");
            let uid = rustix::process::geteuid().as_raw();
            let old = UnixListener::bind(&endpoint).unwrap();
            let old_identity = identity(&endpoint);
            drop(old); // Like process death, std's listener leaves the pathname.
            cleanup_endpoint(&endpoint, uid, old_identity).unwrap();
            let old = UnixListener::bind(&endpoint).unwrap(); // Restart succeeds.
            drop(old);
            // Death between bind and Bound still cleans the fresh private namespace.
            cleanup_socket(
                &directory(&root).unwrap(),
                std::ffi::OsStr::new("control"),
                uid,
                None,
            )
            .unwrap();
            assert!(!endpoint.exists());
            let old = UnixListener::bind(&endpoint).unwrap();
            let old_identity = identity(&endpoint);
            std::fs::remove_file(&endpoint).unwrap();
            let replacement = UnixListener::bind(&endpoint).unwrap();
            cleanup_endpoint(&endpoint, uid, old_identity).unwrap();
            assert!(endpoint.exists());
            drop(old);
            drop(replacement);
            std::fs::remove_file(&endpoint).unwrap();
            std::fs::write(&endpoint, b"preserve regular files").unwrap();
            cleanup_endpoint(&endpoint, uid, identity(&endpoint)).unwrap();
            assert_eq!(std::fs::read(&endpoint).unwrap(), b"preserve regular files");
            let link = root.join("link");
            symlink(&endpoint, &link).unwrap();
            cleanup_endpoint(&link, uid, identity(&link)).unwrap();
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
