//! Linux physical USB ownership. USB/IP and policy remain in the shared engine.
pub mod descriptors;
#[cfg(target_os = "linux")]
pub mod inventory;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub mod native;

/// Maximum bytes in one native transfer.
pub const MAX_TRANSFER: usize = 1024 * 1024;
/// Maximum requests, including owners awaiting callback retirement.
pub const SLOTS: usize = 64;
/// Maximum packets in one ASAP isochronous request.
pub const MAX_ISO: usize = 1024;
/// Maximum configurations admitted by the shared descriptor validator.
pub const MAX_CONFIGURATIONS: usize = 16;
/// Explicit Linux native limits; scheduled ISO and bulk streams are unsupported.
pub const CAPABILITIES: knightbus_core::Capabilities = knightbus_core::Capabilities {
    transfer_bytes: MAX_TRANSFER,
    requests: SLOTS,
    iso_packets: MAX_ISO,
    speeds: knightbus_usb::Speed::ALL_MASK,
    descriptor_bytes: knightbus_usb::MAX_CONFIGURATION,
    configurations: MAX_CONFIGURATIONS,
    remote_wakeup: true,
};

#[cfg(target_os = "linux")]
mod provider;
#[cfg(target_os = "linux")]
pub use provider::Provider;
