//! Linux kernel virtual USB attachment; TLS and USB/IP remain in shared crates.
#[cfg(target_os = "linux")]
pub mod native;
pub mod ports;

/// Endpoint zero and thirty non-default endpoint directions.
pub const SLOTS: usize = 31;
/// Native request payload limit.
pub const MAX_TRANSFER: usize = 1024 * 1024;
/// Native isochronous packet limit.
pub const MAX_ISO: usize = 1024;
/// Bounded requests waiting for an endpoint slot.
pub const MAX_QUEUED: usize = 64;
/// Linux 6.8 vhci accepts USB 1/2 and SuperSpeed, but not SuperSpeedPlus.
pub const CAPABILITIES: knightbus_core::Capabilities = knightbus_core::Capabilities {
    transfer_bytes: MAX_TRANSFER,
    requests: SLOTS,
    iso_packets: MAX_ISO,
    speeds: (1 << knightbus_core::topology::Speed::Low as u32)
        | (1 << knightbus_core::topology::Speed::Full as u32)
        | (1 << knightbus_core::topology::Speed::High as u32)
        | (1 << knightbus_core::topology::Speed::Super as u32),
    descriptor_bytes: knightbus_core::topology::MAX_CONFIGURATION,
    configurations: 1,
    remote_wakeup: false,
};

#[cfg(target_os = "linux")]
mod provider;
#[cfg(target_os = "linux")]
pub use provider::Provider;
