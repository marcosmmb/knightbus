//! Physical inspection delegates to providers and never captures interfaces.
pub use knightbus_core::platform::PhysicalDevice;
use knightbus_core::{Device, Result, platform::Inventory};

/// Enumerate cached physical metadata without claiming interfaces.
pub fn list() -> Result<Vec<PhysicalDevice>> {
    crate::backends::list(Inventory::All)
}
/// Inspect the selected physical incarnation without claiming interfaces.
pub fn inspect(registry: u64) -> Result<Device> {
    crate::backends::inspect(registry)
}
/// Devices suitable for sharing, excluding hubs and alternate-mode billboards.
pub fn shareable() -> Result<Vec<PhysicalDevice>> {
    crate::backends::list(Inventory::Shareable)
}
