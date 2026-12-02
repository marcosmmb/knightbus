//! OS process authority checks and permanently unprivileged worker creation.
use knightbus_core::{Error, Result};

/// Whether the current process has elevated OS authority.
pub fn privileged() -> Result<bool> {
    #[cfg(unix)]
    {
        Ok(rustix::process::geteuid().is_root())
    }
    #[cfg(windows)]
    {
        windows::privileged()
    }
}

/// Reject privileged execution before opening any network service.
pub fn require_unprivileged() -> Result<()> {
    if privileged()? {
        Err(Error::Denied)
    } else {
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::{Child, broker_guard, spawn};
