//! Windows physical USB ownership through the installed UsbDk capture driver.
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod native;
#[cfg(any(windows, test))]
mod policy;

/// Maximum payload in one native request.
pub const MAX_TRANSFER: usize = 1024 * 1024;
/// Leave one Windows wait slot for changes to the pending-event set.
pub const SLOTS: usize = 63;
/// Maximum packet results in one ASAP isochronous request.
pub const MAX_ISO: usize = 1024;
/// UsbDk selects configuration index zero and cannot switch configurations.
pub const CAPABILITIES: knightbus_core::Capabilities = knightbus_core::Capabilities {
    transfer_bytes: MAX_TRANSFER,
    requests: SLOTS,
    iso_packets: MAX_ISO,
    speeds: (1 << knightbus_usb::Speed::Low as u32)
        | (1 << knightbus_usb::Speed::Full as u32)
        | (1 << knightbus_usb::Speed::High as u32)
        | (1 << knightbus_usb::Speed::Super as u32),
    descriptor_bytes: knightbus_usb::MAX_CONFIGURATION,
    configurations: 1,
    remote_wakeup: true,
};
