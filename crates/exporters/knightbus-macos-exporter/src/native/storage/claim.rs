//! Disk Arbitration exclusion is established before the final open-state check.
use super::*;
use std::{
    ffi::{CStr, CString},
    sync::Condvar,
    time::Duration,
};

type Object = *const c_void;
type Approval = unsafe extern "C" fn(Object, *mut c_void) -> Object;
type Claimed = unsafe extern "C" fn(Object, Object, *mut c_void);
const MAX_CLAIMED_DISKS: usize = 16;
// Two inventory snapshots plus retained whole-disk records and their bounded strings.
const METADATA_BYTES: usize = (2 * MAX_MEDIA_ENTRIES + MAX_CLAIMED_DISKS)
    * (size_of::<Media>() + 2 * knightbus_core::host::MAX_DEVICE_NAME_BYTES)
    + MAX_CLAIMED_DISKS * size_of::<Object>();
const CLAIM_TIMEOUT: Duration = Duration::from_secs(3);
// DiskArbitration/DADissenter.h, kDAReturnNotPermitted.
const NOT_PERMITTED: i32 = 0xf8da0008u32 as i32;
const DEFAULT_CLAIM: u32 = 0;
// Synthesized/container mapping requires separate physical-store validation.
const APFS_CONTENT: [&str; 3] = [
    "7C3457EF-0000-11AA-AA11-00306543ECAC",
    "EF57347C-0000-11AA-AA11-00306543ECAC",
    "41504653-0000-11AA-AA11-00306543ECAC",
];
#[link(name = "DiskArbitration", kind = "framework")]
unsafe extern "C" {
    fn DASessionCreate(allocator: Object) -> Object;
    fn DASessionSetDispatchQueue(session: Object, queue: Object);
    fn DADiskCreateFromBSDName(allocator: Object, session: Object, name: *const c_char) -> Object;
    fn DADiskCopyWholeDisk(disk: Object) -> Object;
    fn DADiskCopyIOMedia(disk: Object) -> u32;
    fn DADiskGetBSDName(disk: Object) -> *const c_char;
    fn DADiskClaim(
        disk: Object,
        options: u32,
        release: Approval,
        release_context: *mut c_void,
        callback: Claimed,
        callback_context: *mut c_void,
    );
    fn DADiskUnclaim(disk: Object);
    fn DADissenterCreate(allocator: Object, status: i32, text: Object) -> Object;
    fn DARegisterDiskMountApprovalCallback(
        session: Object,
        matching: Object,
        callback: Approval,
        context: *mut c_void,
    );
    fn DAUnregisterCallback(session: Object, callback: *const c_void, context: *mut c_void);
}
unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attributes: Object) -> Object;
    fn dispatch_sync_f(
        queue: Object,
        context: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void),
    );
    fn dispatch_release(queue: Object);
}
struct Context {
    media: Vec<Media>,
    result: Mutex<(usize, bool)>,
    changed: Condvar,
}
/// Scoped exclusion for one exact physical USB incarnation. It never unmounts,
/// formats or writes a disk. All media must already be cleanly unmounted.
/// Keep this guard until native capture and its callbacks have retired.
pub struct StorageClaim {
    session: Object,
    queue: Object,
    disks: Vec<Object>,
    context: Box<Context>,
    _metadata: MemoryReservation,
}
// SAFETY: DA callbacks run only on the owned serial queue; shared result state is
// synchronized. Drop unschedules and drains that queue before freeing context.
unsafe impl Send for StorageClaim {}
impl StorageClaim {
    /// Claim direct physical media and deny its mount requests until release.
    /// Synthesized APFS storage fails closed pending physical-store validation.
    pub fn acquire(identity: Identity, budget: &Budget) -> Result<Self> {
        let metadata = budget.reserve_memory(METADATA_BYTES)?;
        let before = media_records(identity, false)?;
        validate_layout(&before)?;
        let whole: Vec<_> = before
            .iter()
            .filter(|m| whole_disk_name(&m.name))
            .cloned()
            .collect();
        if whole.len() > MAX_CLAIMED_DISKS {
            return Err(Error::Exhausted);
        }
        // SAFETY: Static labels and null default attributes; each returned owner is checked.
        let session = unsafe { DASessionCreate(ptr::null()) };
        if session.is_null() {
            return Err(Error::Unavailable);
        }
        // SAFETY: Creates a private serial dispatch queue retained until Drop.
        let queue = unsafe { dispatch_queue_create(c"io.knightbus.storage".as_ptr(), ptr::null()) };
        if queue.is_null() {
            // SAFETY: Release the successfully created DA session on this failed path.
            unsafe {
                CFRelease(session);
            }
            return Err(Error::Unavailable);
        }
        let mut claim = Self {
            session,
            queue,
            disks: Vec::new(),
            context: Box::new(Context {
                media: whole,
                result: Mutex::new((0, false)),
                changed: Condvar::new(),
            }),
            _metadata: metadata,
        };
        let context = (&mut *claim.context as *mut Context).cast();
        // SAFETY: The boxed context and serial queue outlive all registered callbacks.
        unsafe {
            DASessionSetDispatchQueue(session, queue);
            DARegisterDiskMountApprovalCallback(session, ptr::null(), approve_mount, context);
        }
        for media in &claim.context.media {
            let name = CString::new(media.name.as_bytes()).map_err(|_| Error::Invalid)?;
            // SAFETY: Session and NUL-terminated kernel-derived BSD name are retained.
            let disk = unsafe { DADiskCreateFromBSDName(ptr::null(), session, name.as_ptr()) };
            if disk.is_null() {
                return Err(Error::NotFound);
            }
            claim.disks.push(disk);
            if disk_identity(disk) != Some((media.name.clone(), media.registry)) {
                return Err(Error::State);
            }
            // SAFETY: Disk and both callback contexts live until claims are revoked and queue drained.
            unsafe {
                DADiskClaim(
                    disk,
                    DEFAULT_CLAIM,
                    refuse_release,
                    context,
                    claimed,
                    context,
                );
            }
        }
        let end = Instant::now() + CLAIM_TIMEOUT;
        let mut result = claim.context.result.lock().map_err(|_| Error::Internal)?;
        while result.0 < claim.disks.len() && !result.1 {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Deadline);
            }
            result = claim
                .context
                .changed
                .wait_timeout(result, remaining)
                .map_err(|_| Error::Internal)?
                .0;
        }
        if result.1 {
            return Err(Error::Denied);
        }
        drop(result);
        // Registration and all claim acknowledgments precede this final check.
        // Reject a mount already in flight, unplug/replug, or a topology change.
        let after = media_records(identity, true)?;
        if before != after {
            return Err(Error::State);
        }
        Ok(claim)
    }
}
pub(super) fn single_disk(media: &[Media]) -> Result<()> {
    validate_layout(media)?;
    // A bridge with multiple LUNs must not unmount additional drives.
    if media.iter().filter(|m| whole_disk_name(&m.name)).count() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(())
}

fn validate_layout(media: &[Media]) -> Result<()> {
    let whole: Vec<_> = media.iter().filter(|m| whole_disk_name(&m.name)).collect();
    if whole.is_empty() {
        return Err(Error::NotFound);
    }
    for entry in media {
        if APFS_CONTENT
            .iter()
            .any(|content| entry.content.eq_ignore_ascii_case(content))
            || !whole
                .iter()
                .any(|disk| member_name(&entry.name, &disk.name))
        {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}
fn member_name(name: &str, whole: &str) -> bool {
    if name == whole {
        return true;
    }
    name.strip_prefix(whole)
        .and_then(|tail| tail.strip_prefix('s'))
        .is_some_and(|tail| !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit()))
}
fn disk_identity(disk: Object) -> Option<(String, u64)> {
    // SAFETY: Callback/owner retains the DA disk throughout this query.
    let name = unsafe { DADiskGetBSDName(disk) };
    if name.is_null() {
        return None;
    }
    // SAFETY: DA returns a NUL-terminated name valid for the disk's lifetime.
    let name = unsafe { CStr::from_ptr(name) }.to_str().ok()?.to_owned();
    // SAFETY: Copy returns an owned IOKit service reference, released by Service.
    let media = Service(unsafe { DADiskCopyIOMedia(disk) });
    if media.0 == 0 {
        return None;
    }
    let mut registry = 0;
    // SAFETY: The owned media reference and output storage remain live.
    if unsafe { IORegistryEntryGetRegistryEntryID(media.0, &mut registry) } != 0 {
        return None;
    }
    Some((name, registry))
}
unsafe extern "C" fn refuse_release(_: Object, _: *mut c_void) -> Object {
    // SAFETY: DA takes ownership of the returned dissenter; no context is accessed.
    unsafe { DADissenterCreate(ptr::null(), NOT_PERMITTED, ptr::null()) }
}
unsafe extern "C" fn approve_mount(disk: Object, context: *mut c_void) -> Object {
    // SAFETY: Registration retains this boxed context until queue draining completes.
    let context = unsafe { &*context.cast::<Context>() };
    // SAFETY: The callback disk is live; Copy returns one owned reference.
    let whole = unsafe { DADiskCopyWholeDisk(disk) };
    if whole.is_null() {
        return ptr::null();
    }
    let identity = disk_identity(whole);
    // SAFETY: Release the Copy result after reading its metadata.
    unsafe {
        CFRelease(whole);
    }
    if identity.is_some_and(|(name, registry)| owns_disk(&context.media, &name, registry)) {
        // SAFETY: DA takes ownership of this denial object.
        unsafe { refuse_release(disk, ptr::null_mut()) }
    } else {
        ptr::null()
    }
}
fn owns_disk(media: &[Media], name: &str, registry: u64) -> bool {
    media
        .iter()
        .any(|media| media.name == name && media.registry == registry)
}
unsafe extern "C" fn claimed(_: Object, dissenter: Object, context: *mut c_void) {
    // SAFETY: Each claim shares the retained boxed context until queue draining.
    let context = unsafe { &*context.cast::<Context>() };
    if let Ok(mut result) = context.result.lock() {
        result.0 += 1;
        result.1 |= !dissenter.is_null();
        context.changed.notify_all();
    }
}
unsafe extern "C" fn barrier(_: *mut c_void) {}
impl Drop for StorageClaim {
    fn drop(&mut self) {
        let context = (&mut *self.context as *mut Context).cast();
        // SAFETY: Unschedule and drain the serial queue before releasing callbacks'
        // boxed context; all session/disk/queue references are uniquely retained here.
        unsafe {
            for disk in &self.disks {
                DADiskUnclaim(*disk);
            }
            DAUnregisterCallback(self.session, approve_mount as *const c_void, context);
            DASessionSetDispatchQueue(self.session, ptr::null());
            dispatch_sync_f(self.queue, ptr::null_mut(), barrier);
            for disk in &self.disks {
                CFRelease(*disk);
            }
            CFRelease(self.session);
            dispatch_release(self.queue);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_unmount_rejects_containers_other_disks_and_multiple_luns() {
        let disk = Media {
            name: "disk4".into(),
            registry: 42,
            content: "GUID_partition_scheme".into(),
        };
        let mut volume = Media {
            name: "disk4s1".into(),
            registry: 43,
            content: "Microsoft Basic Data".into(),
        };
        assert_eq!(single_disk(&[disk.clone(), volume.clone()]), Ok(()));
        volume.content = APFS_CONTENT[0].to_ascii_lowercase();
        assert_eq!(
            single_disk(&[disk.clone(), volume.clone()]),
            Err(Error::Unsupported)
        );
        volume.content.clear();
        for name in ["disk40s1", "disk5"] {
            volume.name = name.into();
            assert_eq!(
                single_disk(&[disk.clone(), volume.clone()]),
                Err(Error::Unsupported)
            );
        }
    }
    #[test]
    fn reused_bsd_names_do_not_claim_a_replacement_incarnation() {
        let media = [Media {
            name: "disk4".into(),
            registry: 42,
            content: String::new(),
        }];
        assert!(owns_disk(&media, "disk4", 42));
        assert!(!owns_disk(&media, "disk4", 43));
        assert!(!owns_disk(&media, "disk40", 42));
    }
    #[test]
    fn partition_membership_never_matches_another_disk_or_a_path() {
        for name in ["disk4", "disk4s1", "disk4s123"] {
            assert!(member_name(name, "disk4"));
        }
        for name in [
            "disk40",
            "disk40s1",
            "disk4s",
            "disk4/other",
            "disk4s../disk5",
        ] {
            assert!(!member_name(name, "disk4"));
        }
    }
    #[test]
    fn synthesized_and_unmapped_layouts_fail_closed() {
        let whole = Media {
            name: "disk4".into(),
            registry: 1,
            content: "GUID_partition_scheme".into(),
        };
        let mut partition = Media {
            name: "disk4s3".into(),
            registry: 2,
            content: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7".into(),
        };
        assert_eq!(validate_layout(&[whole.clone(), partition.clone()]), Ok(()));
        partition.content = APFS_CONTENT[0].into();
        assert_eq!(
            validate_layout(&[whole.clone(), partition.clone()]),
            Err(Error::Unsupported)
        );
        partition.content.clear();
        partition.name = "disk5s1".into();
        assert_eq!(
            validate_layout(&[whole, partition]),
            Err(Error::Unsupported)
        );
    }
}
