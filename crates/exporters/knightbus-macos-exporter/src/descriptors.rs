//! IORegistry identity mapping and USB descriptor validation.
#![forbid(unsafe_code)]
pub use knightbus_core::descriptors::{MAX_CONFIGURATION, configuration};
use knightbus_core::{Device, DeviceKey, Result};
// IORegistry locationID: high byte selects the root bus; the middle two bytes
// preserve the downstream topology within the USB/IP device-number field.
const LOCATION_BUS_SHIFT: u32 = 24;
const LOCATION_DEVICE_SHIFT: u32 = 8;
const LOCATION_DEVICE_MASK: u32 = u16::MAX as u32;
/// Build portable inventory from the physical registry location.
pub fn device(
    key: DeviceKey,
    location: u32,
    speed: u32,
    descriptor: &[u8],
    configs: &[Vec<u8>],
    active: u8,
) -> Result<Device> {
    knightbus_core::descriptors::device(
        key,
        knightbus_core::descriptors::Address {
            path: format!("/IOUSBHost/{location:08x}").as_bytes(),
            bus: (location >> LOCATION_BUS_SHIFT) as u16,
            device: ((location >> LOCATION_DEVICE_SHIFT) & LOCATION_DEVICE_MASK) as u16,
        },
        speed,
        descriptor,
        configs,
        active,
    )
}
