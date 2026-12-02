//! Machine-wide controller coordination in the OS-protected Program Files root.
use super::{windows, *};
use interprocess::os::windows::security_descriptor::{AsSecurityDescriptor, SecurityDescriptor};
use std::{
    os::windows::{
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Com::CoTaskMemFree, IO::OVERLAPPED},
    UI::Shell::{FOLDERID_ProgramFilesX64, SHGetKnownFolderPath},
};

const ADMINISTRATORS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
const LOCK_BYTES: u32 = 1;
const RETRY_INTERVAL: Duration = Duration::from_millis(10);
const MAX_FOLDER_UNITS: usize = 32_768;

/// Controller mutation guard shared by elevated accounts and SYSTEM.
/// The immutable file remains in place after release/crash; process exit releases
/// its byte lock. Ordinary users cannot precreate it in Program Files.
pub struct AdmissionLock(File);
impl AdmissionLock {
    /// Acquire the fixed machine-wide record within the caller's time budget.
    /// Controller mutation requires an elevated administrator or SYSTEM token.
    pub fn acquire(timeout_ms: u32) -> Result<Self> {
        Self::acquire_at(&location()?, timeout_ms, ADMINISTRATORS)
    }
    fn acquire_at(path: &Path, timeout_ms: u32, trusted_owner: &str) -> Result<Self> {
        let file = open(path, trusted_owner)?;
        let end = Instant::now() + Duration::from_millis(timeout_ms.into());
        loop {
            let mut overlapped = OVERLAPPED::default();
            // SAFETY: The synchronous file handle and initialized OVERLAPPED live
            // through this immediate, nonblocking attempt to lock one fixed byte.
            if unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    LOCK_BYTES,
                    0,
                    &mut overlapped,
                )
            } != 0
            {
                return Ok(Self(file));
            }
            // SAFETY: Reads the preceding LockFileEx failure on this thread.
            if unsafe { GetLastError() } != ERROR_LOCK_VIOLATION {
                return Err(Error::Unavailable);
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Deadline);
            }
            std::thread::sleep(remaining.min(RETRY_INTERVAL));
        }
    }
}
impl Drop for AdmissionLock {
    fn drop(&mut self) {
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: This guard owns the handle and the single byte acquired above.
        // Closing the File also releases locks if explicit unlock fails.
        unsafe {
            UnlockFileEx(self.0.as_raw_handle(), 0, LOCK_BYTES, 0, &mut overlapped);
        }
    }
}
fn location() -> Result<PathBuf> {
    let mut raw = ptr::null_mut();
    // SAFETY: Fixed OS-known folder ID; a successful call returns allocated UTF-16.
    if unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, ptr::null_mut(), &mut raw) } < 0
    {
        return Err(Error::Unavailable);
    }
    struct Folder(*mut u16);
    impl Drop for Folder {
        fn drop(&mut self) {
            // SAFETY: SHGetKnownFolderPath allocated this pointer with the COM allocator.
            unsafe {
                CoTaskMemFree(self.0.cast());
            }
        }
    }
    let owner = Folder(raw);
    let mut length = 0;
    // SAFETY: The OS returns a NUL-terminated path retained by owner.
    while length < MAX_FOLDER_UNITS && unsafe { *owner.0.add(length) } != 0 {
        length += 1;
    }
    if length == MAX_FOLDER_UNITS {
        return Err(Error::Invalid);
    }
    // SAFETY: The scan established an initialized UTF-16 range in the live allocation.
    let path = String::from_utf16(unsafe { std::slice::from_raw_parts(owner.0, length) })
        .map_err(|_| Error::Invalid)?;
    Ok(PathBuf::from(path).join("KnightBusUsbipAdmission.lock"))
}
fn open(path: &Path, trusted_owner: &str) -> Result<File> {
    let sddl = widestring::U16CString::from_str(format!(
        "O:{trusted_owner}D:P(A;;FA;;;SY)(A;;FA;;;{trusted_owner})"
    ))
    .map_err(|_| Error::Internal)?;
    let descriptor = SecurityDescriptor::deserialize(&sddl).map_err(|_| Error::Denied)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_sd().cast_mut(),
        bInheritHandle: 0,
    };
    let path = widestring::U16CString::from_os_str(path).map_err(|_| Error::Invalid)?;
    // SAFETY: Path and security attributes remain live for synchronous opening.
    // No delete sharing prevents replacement while any participant holds the record.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Error::Denied);
    }
    // SAFETY: The successfully opened handle has exactly one File owner.
    let file = unsafe { File::from_raw_handle(handle) };
    let metadata = file.metadata().map_err(|_| Error::Denied)?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::Denied);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: File retains the handle, and info is writable output storage.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 || info.nNumberOfLinks != 1 {
        return Err(Error::Denied);
    }
    let mut sd = ptr::null_mut();
    let mut owner = ptr::null_mut();
    // SAFETY: Query the actual opened object; the API returns an allocated descriptor.
    if unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    } != 0
    {
        return Err(Error::Denied);
    }
    let _descriptor = windows::Local(sd);
    // SAFETY: Both the SID and ACL are inside the retained security descriptor.
    let owner = unsafe { windows::sid_string(owner)? };
    if owner != trusted_owner && owner != SYSTEM {
        return Err(Error::Denied);
    }
    // SAFETY: The descriptor remains live; exact admin/SYSTEM grants exclude other writers.
    unsafe {
        windows::verify_file_acl(sd, trusted_owner)?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CHILD_PATH: &str = "KNIGHTBUS_ADMISSION_TEST_PATH";
    #[test]
    fn exiting_lock_owner() {
        let Some(path) = std::env::var_os(CHILD_PATH) else {
            return;
        };
        let _guard =
            AdmissionLock::acquire_at(Path::new(&path), 0, &windows::user().unwrap()).unwrap();
        // Deliberately bypass Drop: Windows must release the process's byte lock.
        std::process::exit(0);
    }
    #[test]
    fn process_exit_releases_the_record_without_replacing_it() {
        let path = std::env::temp_dir().join(format!("kb-abandoned-lock-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "private::machine::tests::exiting_lock_owner"])
            .env(CHILD_PATH, &path)
            .status()
            .unwrap();
        assert!(status.success());
        let user = windows::user().unwrap();
        drop(AdmissionLock::acquire_at(&path, 0, &user).unwrap());
        // An account-owned private file cannot substitute for the machine policy.
        assert!(matches!(
            AdmissionLock::acquire_at(&path, 0, ADMINISTRATORS),
            Err(Error::Denied)
        ));
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn record_contention_is_bounded_and_release_allows_reacquisition() {
        let root = std::env::temp_dir().join(format!("kb-machine-lock-{}", std::process::id()));
        // Real controller path is never created or modified by an ordinary test.
        let user = windows::user().unwrap();
        let first = AdmissionLock::acquire_at(&root, 0, &user).unwrap();
        assert!(matches!(
            AdmissionLock::acquire_at(&root, 0, &user),
            Err(Error::Deadline)
        ));
        assert!(
            std::fs::remove_file(&root).is_err(),
            "live coordination cannot be replaced"
        );
        drop(first);
        drop(AdmissionLock::acquire_at(&root, 0, &user).unwrap());
        std::fs::remove_file(root).unwrap();
    }
    #[test]
    fn unprotected_precreated_records_are_rejected() {
        let user = windows::user().unwrap();
        let root = std::env::temp_dir().join(format!("kb-untrusted-lock-{}", std::process::id()));
        std::fs::write(&root, []).unwrap();
        assert!(matches!(
            AdmissionLock::acquire_at(&root, 0, &user),
            Err(Error::Denied)
        ));
        std::fs::remove_file(root).unwrap();
    }
}
