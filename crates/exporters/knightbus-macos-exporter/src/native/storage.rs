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
fn storage_access(registry: u64, allow_bsd_denial: bool) -> Result<()> {
    const MAX_REGISTRY_ATTEMPTS: usize = 3;
    // Darwin sys/errno.h: BSD file permissions, distinct from TCC's EPERM denial.
    const BSD_ACCESS_DENIED: i32 = 13;
    let id = enumerate()?
        .into_iter()
        .find(|id| id.registry_id == registry)
        .ok_or(Error::NotFound)?;
    if !share_candidate(id) {
        return Err(Error::Unsupported);
    }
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
    let mut names = Vec::new();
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
