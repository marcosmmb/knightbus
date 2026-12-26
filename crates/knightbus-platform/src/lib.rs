//! Native provider selection. Shared hosting depends on contracts, not OS APIs.
pub mod application;
use knightbus_core::platform::{ExporterProvider, ImporterProvider};

#[cfg(target_os = "macos")]
mod selected {
    use super::*;
    pub static EXPORTER: Option<&dyn ExporterProvider> =
        Some(&knightbus_macos_exporter::native::Provider);
    pub static IMPORTER: Option<&dyn ImporterProvider> =
        Some(&knightbus_macos_importer::native::Provider);
    pub const BROKER_EXPORTER: bool = true;
    pub const BROKER_IMPORTER: bool = true;
}
#[cfg(target_os = "linux")]
mod selected {
    use super::*;
    pub static EXPORTER: Option<&dyn ExporterProvider> =
        Some(&knightbus_linux_exporter::native::Provider);
    pub static IMPORTER: Option<&dyn ImporterProvider> =
        Some(&knightbus_linux_importer::native::Provider);
    pub const BROKER_EXPORTER: bool = false;
    pub const BROKER_IMPORTER: bool = false;
}
#[cfg(windows)]
mod selected {
    use super::*;
    pub static EXPORTER: Option<&dyn ExporterProvider> =
        Some(&knightbus_windows_exporter::native::Provider);
    pub static IMPORTER: Option<&dyn ImporterProvider> =
        Some(&knightbus_windows_importer::native::Provider);
    pub const BROKER_EXPORTER: bool = true;
    pub const BROKER_IMPORTER: bool = true;
}
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod selected {
    use super::*;
    pub static EXPORTER: Option<&dyn ExporterProvider> = None;
    pub static IMPORTER: Option<&dyn ImporterProvider> = None;
    pub const BROKER_EXPORTER: bool = false;
    pub const BROKER_IMPORTER: bool = false;
}
/// Exporter available in this build, independent of runtime permissions.
pub fn exporter() -> Option<&'static dyn ExporterProvider> {
    selected::EXPORTER
}
/// Importer available in this build, independent of driver installation.
pub fn importer() -> Option<&'static dyn ImporterProvider> {
    selected::IMPORTER
}
/// Exporter supported by the privileged broker protocol on this platform.
pub fn broker_exporter() -> Option<&'static dyn ExporterProvider> {
    exporter().filter(|_| selected::BROKER_EXPORTER)
}
/// Importer supported by the privileged broker protocol on this platform.
pub fn broker_importer() -> Option<&'static dyn ImporterProvider> {
    importer().filter(|_| selected::BROKER_IMPORTER)
}

/// Explicit macOS app-session consent API, outside portable hosting.
#[cfg(target_os = "macos")]
pub use knightbus_macos_exporter as macos;

/// Legacy macOS root services cannot use a user's account-bound key store.
pub fn owner_only_identity() -> bool {
    #[cfg(target_os = "macos")]
    {
        rustix::process::geteuid().is_root()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Reject filesystem control endpoints inside a credential store.
pub fn validate_endpoint(
    state: &std::path::Path,
    endpoint: &std::path::Path,
) -> knightbus_core::Result<()> {
    #[cfg(unix)]
    {
        use knightbus_core::Error;
        let state = state.canonicalize().map_err(|_| Error::NotFound)?;
        let parent = endpoint
            .parent()
            .ok_or(Error::Invalid)?
            .canonicalize()
            .map_err(|_| Error::NotFound)?;
        if parent.starts_with(state) {
            return Err(Error::Denied);
        }
    }
    #[cfg(not(unix))]
    let _ = (state, endpoint);
    Ok(())
}
