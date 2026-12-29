use super::*;
mod claim;
pub use claim::StorageClaim;
const MAX_MEDIA_ENTRIES: usize = 1024;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Media {
    name: String,
    registry: u64,
    content: String,
}

/// Snapshot the USB media without opening or unmounting any volume.
pub(super) fn plan(registry: u64) -> Result<knightbus_core::platform::StoragePlan> {
    let id = storage_identity(registry)?;
    let media = media_records(id, false)?;
    claim::validate_layout(&media)?;
    match media_records(id, true) {
        Ok(closed) if closed == media => {}
        Ok(_) => return Err(Error::State),
        Err(Error::Denied) => {
            unmount_target(&media)?;
        }
        Err(error) => return Err(error),
    }
    Ok(knightbus_core::platform::StoragePlan::new(
        media,
        move || media_records(id, false),
        move |before, cancelled| unmount(id, before, cancelled),
    ))
}

fn unmount(id: Identity, before: &[Media], cancelled: &dyn Fn() -> bool) -> Result<()> {
    let registry = id.registry_id;
    request_storage_consent(registry)?;
    if cancelled() {
        return Err(Error::Cancelled);
    }
    if media_records(id, false)? != before {
        return Err(Error::State);
    }
    match media_records(id, true) {
        Ok(now) if now == before => Ok(()),
        Ok(_) => Err(Error::State),
        Err(Error::Denied) => {
            let uuid = unmount_target(before)?;
            if cancelled() {
                return Err(Error::Cancelled);
            }
            // diskutil asks Disk Arbitration as the logged-in user. Never
            // force, eject or accept a client-supplied path or BSD number.
            let status = std::process::Command::new("/usr/sbin/diskutil")
                .args(["unmountDisk", &uuid])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|_| Error::Unavailable)?;
            if !status.success() || media_records(id, true)? != before {
                return Err(Error::State);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

// A partition UUID selects its parent disk for unmountDisk. Refuse ambiguous
// clones and layouts without a stable identifier rather than targeting a
// reusable BSD number. The capture claim independently verifies IOMedia IDs.
fn unmount_target(media: &[Media]) -> Result<String> {
    let mut iterator = 0;
    // SAFETY: IOKit consumes the matching dictionary. Service owns each
    // successful iterator and entry until it goes out of scope.
    unsafe {
        let matching = IOServiceMatching(c"IOMedia".as_ptr());
        if matching.is_null()
            || IOServiceGetMatchingServices(0, matching, &mut iterator) != 0
            || iterator == 0
        {
            return Err(Error::Unavailable);
        }
    }
    let iterator = Service(iterator);
    let mut ids = Vec::new();
    for _ in 0..MAX_MEDIA_ENTRIES {
        // SAFETY: The iterator remains retained throughout the loop.
        let entry = Service(unsafe { IOIteratorNext(iterator.0) });
        if entry.0 == 0 {
            // SAFETY: Validity is checked before accepting a completed scan.
            if unsafe { IOIteratorIsValid(iterator.0) } == 0 {
                return Err(Error::Unavailable);
            }
            return unique_partition(media, &ids);
        }
        if let Some(uuid) = string_property(entry.0, c"UUID") {
            let mut registry = 0;
            // SAFETY: entry is live and registry is writable output storage.
            if unsafe { IORegistryEntryGetRegistryEntryID(entry.0, &mut registry) } != 0 {
                return Err(Error::Unavailable);
            }
            ids.push((registry, uuid));
        }
    }
    Err(Error::Exhausted)
}

fn unique_partition(media: &[Media], ids: &[(u64, String)]) -> Result<String> {
    const UUID_GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let (_, uuid) = ids
        .iter()
        .find(|(registry, _)| {
            media
                .iter()
                .any(|m| m.registry == *registry && !whole_disk_name(&m.name))
        })
        .ok_or(Error::Unsupported)?;
    if !uuid.split('-').map(str::len).eq(UUID_GROUPS)
        || !uuid.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
        || ids
            .iter()
            .filter(|(_, other)| uuid.eq_ignore_ascii_case(other))
            .count()
            != 1
    {
        return Err(Error::Unsupported);
    }
    Ok(uuid.clone())
}

/// Ask macOS for removable-volume access without reading, writing or claiming a drive.
/// The helper must inherit the app's user-session identity at startup.
pub fn request_storage_access(registry: u64) -> Result<()> {
    storage_access(registry, false)
}
/// Trigger removable-volume consent in the foreground app before asking its helper.
/// The ordinary account may still lack BSD access to the raw device after consent.
pub fn request_storage_consent(registry: u64) -> Result<()> {
    storage_access(registry, true)
}
fn storage_identity(registry: u64) -> Result<Identity> {
    let id = enumerate()?
        .into_iter()
        .find(|id| id.registry_id == registry)
        .ok_or(Error::NotFound)?;
    if !share_candidate(id) {
        return Err(Error::Unsupported);
    }
    Ok(id)
}
fn storage_access(registry: u64, allow_bsd_denial: bool) -> Result<()> {
    let id = storage_identity(registry)?;
    const MAX_REGISTRY_ATTEMPTS: usize = 3;
    // Darwin sys/errno.h: BSD file permissions, distinct from TCC's EPERM denial.
    const BSD_ACCESS_DENIED: i32 = 13;
    let mut names = Err(Error::Unavailable);
    for _ in 0..MAX_REGISTRY_ATTEMPTS {
        names = storage_media(id);
        if names != Err(Error::Unavailable) {
            break;
        }
    }
    // Do not hold a live registry iterator across the interactive permission dialog.
    for name in names? {
        find(id)?;
        match std::fs::File::open(format!("/dev/r{name}")) {
            Ok(file) => drop(file),
            Err(error) if allow_bsd_denial && error.raw_os_error() == Some(BSD_ACCESS_DENIED) => {}
            Err(error) => {
                return Err(match error.kind() {
                    std::io::ErrorKind::PermissionDenied => Error::Denied,
                    std::io::ErrorKind::NotFound => Error::NotFound,
                    _ => Error::Unavailable,
                });
            }
        }
    }
    Ok(())
}
fn storage_media(id: Identity) -> Result<Vec<String>> {
    media_names(id, false)
}
pub(super) fn media_names(id: Identity, require_closed: bool) -> Result<Vec<String>> {
    let names: Vec<_> = media_records(id, require_closed)?
        .into_iter()
        .filter(|media| whole_disk_name(&media.name))
        .map(|media| media.name)
        .collect();
    if names.is_empty() {
        Err(Error::NotFound)
    } else {
        Ok(names)
    }
}
fn media_records(id: Identity, require_closed: bool) -> Result<Vec<Media>> {
    let entry = find(id)?;
    let mut iterator = 0;
    // SAFETY: the retained USB entry anchors a recursive iterator to this device only.
    if unsafe {
        IORegistryEntryCreateIterator(
            entry.0,
            c"IOService".as_ptr(),
            objc2_io_kit::kIORegistryIterateRecursively,
            &mut iterator,
        )
    } != 0
    {
        return Err(Error::Unavailable);
    }
    let iterator = Service(iterator);
    let mut names: Vec<Media> = Vec::new();
    for _ in 0..MAX_MEDIA_ENTRIES {
        // SAFETY: The retained iterator stays live; Service owns each returned reference.
        let media = Service(unsafe { IOIteratorNext(iterator.0) });
        if media.0 == 0 {
            // SAFETY: The iterator is retained until this enumeration finishes.
            if unsafe { IOIteratorIsValid(iterator.0) } == 0 {
                return Err(Error::Unavailable);
            }
            return if names.is_empty() {
                Err(Error::NotFound)
            } else {
                names.sort_by_key(|entry| entry.registry);
                Ok(names)
            };
        }
        // SAFETY: The retained media reference and static NUL-terminated class name are valid.
        if unsafe { IOObjectConformsTo(media.0, c"IOMedia".as_ptr()) } == 0 {
            continue;
        }
        if require_closed && media_open(media.0)? {
            return Err(Error::Denied);
        }
        let Some(name) = string_property(media.0, c"BSD Name") else {
            continue;
        };
        let mut registry = 0;
        // SAFETY: The retained IOMedia reference and writable ID output are valid.
        if unsafe { IORegistryEntryGetRegistryEntryID(media.0, &mut registry) } != 0 {
            return Err(Error::Unavailable);
        }
        // Kernel-only records: no IPC-provided path can select a disk.
        names.push(Media {
            name,
            registry,
            content: string_property(media.0, c"Content").unwrap_or_default(),
        });
    }
    Err(Error::Exhausted)
}
fn media_open(entry: u32) -> Result<bool> {
    // SAFETY: retained property, checked CFBoolean type, and balanced CF releases.
    unsafe {
        let key = CFStringCreateWithCString(ptr::null(), c"Open".as_ptr(), CF_STRING_ENCODING_UTF8);
        if key.is_null() {
            return Err(Error::Unavailable);
        }
        let value = IORegistryEntryCreateCFProperty(entry, key, ptr::null(), 0);
        CFRelease(key);
        if value.is_null() {
            return Err(Error::Unavailable);
        }
        let result = if CFGetTypeID(value) == CFBooleanGetTypeID() {
            Ok(CFBooleanGetValue(value))
        } else {
            Err(Error::Invalid)
        };
        CFRelease(value);
        result
    }
}
fn whole_disk_name(name: &str) -> bool {
    name.strip_prefix("disk")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unmount_uses_only_a_unique_partition_on_the_selected_disk() {
        use super::*;
        let media = [Media {
            name: "disk4s1".into(),
            registry: 42,
            content: String::new(),
        }];
        let uuid = "ABCDEF12-1234-5678-90AB-123456789ABC";
        assert_eq!(
            unique_partition(&media, &[(42, uuid.into())]).unwrap(),
            uuid
        );
        for ids in [
            vec![(99, uuid.into())],
            vec![(42, uuid.into()), (99, uuid.to_lowercase())],
            vec![(42, "disk4".into())],
            vec![(42, "-force".into())],
        ] {
            assert_eq!(unique_partition(&media, &ids), Err(Error::Unsupported));
        }
    }
    #[test]
    fn only_kernel_whole_disk_names_can_form_permission_paths() {
        assert!(super::whole_disk_name("disk4"));
        assert!(super::whole_disk_name("disk123"));
        for name in [
            "disk",
            "disk4s3",
            "disk-1",
            "../disk4",
            "disk4/../../etc/passwd",
            "/dev/disk4",
            "disk４",
        ] {
            assert!(!super::whole_disk_name(name), "{name}");
        }
    }
}
