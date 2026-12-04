//! macOS virtual USB controller, driven by the shared importer worker.
#[cfg(target_os = "macos")]
pub mod native;

/// One request per endpoint direction, including endpoint zero.
pub const SLOTS: usize = 31;
/// Maximum non-isochronous transfer size.
pub const MAX_TRANSFER: usize = 1024 * 1024;
/// Control, bulk and interrupt support. Isochronous scheduling is not advertised.
pub const CAPABILITIES: knightbus_core::Capabilities = knightbus_core::Capabilities {
    transfer_bytes: MAX_TRANSFER,
    requests: SLOTS,
    iso_packets: 0,
    speeds: (1 << knightbus_core::topology::Speed::Low as u32)
        | (1 << knightbus_core::topology::Speed::Full as u32)
        | (1 << knightbus_core::topology::Speed::High as u32),
    descriptor_bytes: knightbus_core::topology::MAX_CONFIGURATION,
    configurations: 1,
    remote_wakeup: false,
};
