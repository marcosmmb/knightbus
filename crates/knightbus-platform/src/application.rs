//! Native permission policy for applications using the managed SDK.
use knightbus_core::{Error, Result};
use std::path::PathBuf;

/// An explicit application profile or the per-user directory for a simple app name.
pub fn profile(path: &std::path::Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    let name = path.to_str().ok_or(Error::Invalid)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(Error::Invalid);
    }
    #[cfg(windows)]
    let root = directory("LOCALAPPDATA");
    #[cfg(target_os = "macos")]
    let root = directory("HOME").map(|p| p.join("Library/Application Support"));
    #[cfg(not(any(windows, target_os = "macos")))]
    let root =
        directory("XDG_DATA_HOME").or_else(|| directory("HOME").map(|p| p.join(".local/share")));
    Ok(root.ok_or(Error::Unavailable)?.join(name))
}

fn directory(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Default authenticated management endpoint for the current account.
#[cfg(windows)]
pub fn endpoint() -> Result<PathBuf> {
    Ok(PathBuf::from(r"\\.\pipe\knightbus-control"))
}

/// Socket exposed by the local service for this login session.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn endpoint() -> Result<PathBuf> {
    directory("XDG_RUNTIME_DIR")
        .map(|p| p.join("knightbus/control"))
        .ok_or(Error::Unavailable)
}

/// Decide before any mutation. Never retry a denied operation on another host.
pub fn needs_service(importing: bool, privileged: bool) -> Result<bool> {
    if privileged {
        return Ok(false);
    }
    // The Windows controller admission lock requires an enabled administrator token.
    #[cfg(windows)]
    {
        let _ = importing;
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    {
        Ok(importing || !knightbus_macos_exporter::native::has_capture_entitlement()?)
    }
    #[cfg(target_os = "linux")]
    {
        // Opening the sysfs attribute does not issue an attach. Respect delegated
        // vhci permissions and keep libusb discovery and export in process.
        Ok(importing
            && std::fs::OpenOptions::new()
                .write(true)
                .open("/sys/devices/platform/vhci_hcd.0/attach")
                .is_err()
            && endpoint().is_ok_and(|p| p.exists()))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = importing;
        Err(Error::Unsupported)
    }
}

/// Only advertise storage where the platform verifies the physical media,
/// can unmount without force, and holds a mount exclusion during capture.
pub fn storage_candidate(registry: u64) -> bool {
    #[cfg(target_os = "macos")]
    return knightbus_macos_exporter::native::storage_candidate(registry).is_ok();
    #[cfg(not(target_os = "macos"))]
    {
        let _ = registry;
        false
    }
}

/// Exercise one explicit approval in the foreground application, even when a
/// privileged service will perform the subsequent native claim.
pub fn unmount_storage(registry: u64, cancelled: &dyn Fn() -> bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    return knightbus_macos_exporter::native::unmount_storage(registry, cancelled);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (registry, cancelled);
        Err(Error::Unsupported)
    }
}

/// Request any native interactive permission required for direct capture.
pub fn authorize_capture(registry: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    if !rustix::process::geteuid().is_root() {
        return knightbus_macos_exporter::native::authorize_capture(
            registry.parse().map_err(|_| Error::Invalid)?,
        );
    }
    let _ = registry;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_profile_or_single_name() {
        for invalid in ["", "..", "../other", "folder/name", "C:relative"] {
            assert_eq!(profile(std::path::Path::new(invalid)), Err(Error::Invalid));
        }
        let base = std::env::temp_dir();
        assert_eq!(profile(&base).unwrap(), base);
    }
    #[test]
    fn native_authority() {
        for importing in [false, true] {
            assert!(!needs_service(importing, true).unwrap());
        }
        #[cfg(any(windows, target_os = "macos"))]
        assert!(needs_service(true, false).unwrap());
    }
}
