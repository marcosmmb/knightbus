//! Read-only sysfs inventory. No interface is claimed during discovery.
use knightbus_core::{Device, DeviceId, DeviceKey, Error, Result};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Linux USB device inventory, excluding interface entries.
pub const SYSFS_DEVICES: &str = "/sys/bus/usb/devices";
const USBFS_DEVICES: &str = "/dev/bus/usb";
const DECIMAL_RADIX: u32 = 10;
const HEX_RADIX: u32 = 16;
const MAX_ATTRIBUTE: usize = 4096;
const MAX_DEVICES: usize = 1024;

/// Kernel incarnation and physical address, not a VID/PID authorization identity.
#[derive(Clone, Debug)]
pub struct Identity {
    /// sysfs inode identifying this physical incarnation.
    pub registry_id: u64,
    /// Physical USB bus.
    pub bus: u16,
    /// Device address on that bus.
    pub address: u16,
    /// Vendor metadata.
    pub vendor: u16,
    /// Product metadata.
    pub product: u16,
    /// OS-cached product name.
    pub name: Option<String>,
    /// Device class, used to exclude hubs and billboards from sharing.
    pub class: u8,
    pub(crate) path: PathBuf,
}
impl Identity {
    /// Generation-bound identity for physical inspection.
    pub fn device_key(&self) -> DeviceKey {
        DeviceKey {
            id: DeviceId(self.registry_id),
            generation: self.registry_id,
        }
    }
    /// Reject a removed or replaced sysfs object, including address reuse.
    pub fn present(&self) -> bool {
        fs::metadata(&self.path).is_ok_and(|m| m.ino() == self.registry_id)
    }
    pub(crate) fn usbfs(&self) -> PathBuf {
        Path::new(USBFS_DEVICES).join(format!("{:03}/{:03}", self.bus, self.address))
    }
}
pub(crate) fn io_error(error: std::io::Error) -> Error {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => Error::Denied,
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::Unavailable,
    }
}
pub(crate) fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(io_error)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > limit {
        return Err(Error::Exhausted);
    }
    Ok(bytes)
}
pub(crate) fn attribute(path: &Path, name: &str) -> Result<String> {
    String::from_utf8(read(&path.join(name), MAX_ATTRIBUTE)?).map_err(|_| Error::Invalid)
}
fn number(path: &Path, name: &str, radix: u32) -> Result<u16> {
    u16::from_str_radix(attribute(path, name)?.trim(), radix).map_err(|_| Error::Invalid)
}
/// Enumerate kernel-cached identities without opening USB or detaching drivers.
pub fn enumerate() -> Result<Vec<Identity>> {
    let mut devices = Vec::new();
    for entry in fs::read_dir(SYSFS_DEVICES).map_err(io_error)? {
        let path = entry.map_err(io_error)?.path();
        // Interface directories have no idVendor. Hot-unplug races are skipped.
        let result = (|| {
            let vendor = number(&path, "idVendor", HEX_RADIX)?;
            let identity = Identity {
                registry_id: fs::metadata(&path).map_err(io_error)?.ino(),
                bus: number(&path, "busnum", DECIMAL_RADIX)?,
                address: number(&path, "devnum", DECIMAL_RADIX)?,
                vendor,
                product: number(&path, "idProduct", HEX_RADIX)?,
                name: attribute(&path, "product")
                    .ok()
                    .map(|s| s.trim().to_owned()),
                class: number(&path, "bDeviceClass", HEX_RADIX)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
                path,
            };
            if !identity.present() {
                return Err(Error::NotFound);
            }
            Ok(identity)
        })();
        match result {
            Ok(identity) => {
                if devices.len() == MAX_DEVICES {
                    return Err(Error::Exhausted);
                }
                devices.push(identity);
            }
            Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    devices.sort_by_key(|d| (d.bus, d.address));
    Ok(devices)
}
/// Validated metadata retained until authorized physical acquisition.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// Exact physical incarnation selected by the caller.
    pub identity: Identity,
    /// Shared core descriptor model.
    pub device: Device,
    pub(crate) usbfs_inode: u64,
}
/// Inspect cached descriptors and reject unconfigured/unsupported devices.
pub fn inspect(identity: Identity, key: DeviceKey) -> Result<Snapshot> {
    if !identity.present() {
        return Err(Error::NotFound);
    }
    let bytes = read(
        &identity.path.join("descriptors"),
        crate::descriptors::MAX_DESCRIPTORS,
    )?;
    let active = number(&identity.path, "bConfigurationValue", DECIMAL_RADIX)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let speed = crate::descriptors::speed(&attribute(&identity.path, "speed")?)?;
    let device = crate::descriptors::device(
        key,
        knightbus_core::descriptors::Address {
            path: identity.path.as_os_str().as_encoded_bytes(),
            bus: identity.bus,
            device: identity.address,
        },
        speed as u32,
        active,
        &bytes,
    )?;
    let usbfs_inode = fs::metadata(identity.usbfs()).map_err(io_error)?.ino();
    if !identity.present() {
        return Err(Error::NotFound);
    }
    Ok(Snapshot {
        identity,
        device,
        usbfs_inode,
    })
}
