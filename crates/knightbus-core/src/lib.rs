//! Host-neutral policy, sessions and bounded transfer ownership.
//!
//! Drive [`Engine::tick`] with an injected monotonic clock. Backend methods are
//! nonblocking polls. Device workers own scheduling and retirement; native
//! drivers supply OS operations. No socket, platform FFI or async runtime lives here.
#![forbid(unsafe_code)]
mod backend;
/// Product build version, independent of the control protocol and C ABI versions.
/// Development builds append the Git short hash; official releases omit it.
pub const VERSION: &str = env!("KNIGHTBUS_BUILD_VERSION");
/// NUL-terminated product version for foreign interfaces; valid for the process lifetime.
pub const VERSION_C: &std::ffi::CStr = match std::ffi::CStr::from_bytes_with_nul(
    concat!(env!("KNIGHTBUS_BUILD_VERSION"), "\0").as_bytes(),
) {
    Ok(value) => value,
    Err(_) => panic!("invalid build version"),
};
mod control;
pub mod diagnostics;
mod engine;
mod model;
mod queue;
mod resource;
mod transfer;
pub use backend::*;
pub use control::*;
pub use engine::*;
pub use knightbus_usbip as usbip;
pub use model::*;
pub use resource::*;
pub use transfer::*;

mod wake;
pub use wake::WakeSource;

/// Portable physical-device worker and native contract.
pub mod exporter;

/// Checked USB descriptor parsing and inventory construction.
pub mod descriptors;

/// Allocation-free descriptor types shared with native drivers.
pub use knightbus_usb as topology;

mod descriptor_set;
pub use descriptor_set::DescriptorSet;

/// Virtual-device worker and native operation contract.
pub mod importer;

mod capabilities;
pub use capabilities::Capabilities;

mod signal;
pub use signal::ThreadSignal;

/// Administrator-only host setup contract shared by every management client.
pub mod host;

/// Discovery and native backend construction contracts.
pub mod platform;
