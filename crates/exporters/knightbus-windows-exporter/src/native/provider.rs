//! Read-only inventory and lazy, broker-authorized capture.
use super::{
    Native,
    api::{Api, Info},
};
use knightbus_core::{platform::*, *};
use knightbus_usb as usb;
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    sync::Arc,
};
use windows_sys::Win32::Devices::{DeviceAndDriverInstallation::*, Properties::*};
use windows_sys::core::w;

/// Windows physical-device provider; UsbDk is loaded only when discovery is requested.
pub struct Provider;
#[derive(Clone)]
pub(super) struct Snapshot {
    pub info: Info,
    pub arrival: u64,
    pub device: Device,
}
fn text(units: &[u16]) -> Result<String> {
    let end = units.iter().position(|&c| c == 0).ok_or(Error::Invalid)?;
    String::from_utf16(&units[..end]).map_err(|_| Error::Invalid)
}
fn path(info: &Info) -> Result<String> {
    Ok(format!(
        "{}\\{}",
        text(&info.id.device)?,
        text(&info.id.instance)?
    ))
}
pub(super) const MAX_PNP_ID_UNITS: u32 = 64 * 1024;
pub(super) fn node(info: &Info) -> Result<u32> {
    let mut node = 0;
    let id: Vec<_> = path(info)?.encode_utf16().chain(Some(0)).collect();
    // SAFETY: terminated device instance ID and writable node output.
    if unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } == CR_SUCCESS
    {
        return Ok(node);
    }
    // For a non-unique bus instance ID, Windows adds a parent prefix. Match
    // only a unique present PnP node on the same port; ambiguity fails closed.
    let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
    let mut units = 0;
    // SAFETY: constant enumerator and writable size output.
    if unsafe { CM_Get_Device_ID_List_SizeW(&mut units, w!("USB"), flags) } != CR_SUCCESS
        || units > MAX_PNP_ID_UNITS
    {
        return Err(Error::Unavailable);
    }
    let mut ids = vec![0u16; units as usize];
    // SAFETY: allocated UTF-16 MULTI_SZ storage with exactly the advertised capacity.
    if unsafe { CM_Get_Device_ID_ListW(w!("USB"), ids.as_mut_ptr(), units, flags) } != CR_SUCCESS {
        return Err(Error::Unavailable);
    }
    let device = text(&info.id.device)?;
    let instance = text(&info.id.instance)?;
    let mut found = None;
    for candidate in ids.split(|&c| c == 0).filter(|c| !c.is_empty()) {
        let candidate_text = String::from_utf16(candidate).map_err(|_| Error::Invalid)?;
        if !crate::policy::pnp_candidate(&device, &instance, &candidate_text) {
            continue;
        }
        let id: Vec<_> = candidate.iter().copied().chain(Some(0)).collect();
        // SAFETY: valid terminated candidate and writable node output.
        if unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
            != CR_SUCCESS
        {
            continue;
        }
        let mut port = 0u32;
        let mut kind = 0;
        let mut bytes = size_of::<u32>() as u32;
        // SAFETY: exact UINT32 property output storage.
        if unsafe {
            CM_Get_DevNode_PropertyW(
                node,
                &DEVPKEY_Device_Address,
                &mut kind,
                (&mut port as *mut u32).cast(),
                &mut bytes,
                0,
            )
        } != CR_SUCCESS
            || kind != DEVPROP_TYPE_UINT32
            || bytes != size_of::<u32>() as u32
            || u64::from(port) != info.port
        {
            continue;
        }
        if found.is_some() {
            return Err(Error::Unsupported);
        }
        found = Some(node);
    }
    found.ok_or(Error::NotFound)
}
pub(super) fn arrival(info: &Info) -> Result<u64> {
    node_arrival(node(info)?)
}
pub(super) fn node_arrival(node: u32) -> Result<u64> {
    let mut value = 0u64;
    let mut kind = 0;
    let mut bytes = size_of::<u64>() as u32;
    // SAFETY: FILETIME-sized property storage with exact advertised capacity.
    if unsafe {
        CM_Get_DevNode_PropertyW(
            node,
            &DEVPKEY_Device_LastArrivalDate,
            &mut kind,
            (&mut value as *mut u64).cast(),
            &mut bytes,
            0,
        )
    } != CR_SUCCESS
        || kind != DEVPROP_TYPE_FILETIME
        || bytes != size_of::<u64>() as u32
        || value == 0
    {
        return Err(Error::Unavailable);
    }
    Ok(value)
}
fn registry(info: &Info, arrival: u64) -> u64 {
    let mut hash = DefaultHasher::new();
    info.id.device.hash(&mut hash);
    info.id.instance.hash(&mut hash);
    info.filter.hash(&mut hash);
    info.port.hash(&mut hash);
    arrival.hash(&mut hash);
    hash.finish().max(1)
}
fn select(api: &Api, selected: u64) -> Result<(Info, u64)> {
    let mut found = None;
    let devices = api.devices()?;
    for info in &devices {
        if !super::api::unique_identity(&devices, info) {
            continue;
        }
        let when = match arrival(info) {
            Ok(when) => when,
            Err(Error::NotFound | Error::Unsupported) => continue,
            Err(e) => return Err(e),
        };
        if registry(info, when) == selected {
            if found.is_some() {
                return Err(Error::Invalid);
            }
            found = Some((info.clone(), when));
        }
    }
    found.ok_or(Error::NotFound)
}
fn inspect(api: &Api, info: Info, when: u64, generation: u64) -> Result<Snapshot> {
    let count = usize::from(info.descriptor[usb::device::CONFIGURATIONS]);
    if count == 0 || count > crate::CAPABILITIES.configurations {
        return Err(Error::Unsupported);
    }
    let configurations = (0..count)
        .map(|i| api.configuration(&info.id, i as u64))
        .collect::<Result<Vec<_>>>()?;
    let active = configurations[0][usb::configuration::VALUE];
    let speed = match info.speed {
        v if v == super::api::Speed::Low as u64 => usb::Speed::Low,
        v if v == super::api::Speed::Full as u64 => usb::Speed::Full,
        v if v == super::api::Speed::High as u64 => usb::Speed::High,
        v if v == super::api::Speed::Super as u64 => usb::Speed::Super,
        _ => return Err(Error::Unsupported),
    };
    let key = registry(&info, when);
    let native_path = format!("usbdk/{key:016x}");
    let device = descriptors::device(
        DeviceKey {
            id: DeviceId(key),
            generation,
        },
        descriptors::Address {
            path: native_path.as_bytes(),
            bus: info.filter.try_into().map_err(|_| Error::Unsupported)?,
            device: info.port.try_into().map_err(|_| Error::Unsupported)?,
        },
        speed as u32,
        &info.descriptor,
        &configurations,
        active,
    )?;
    if arrival(&info)? != when {
        return Err(Error::NotFound);
    }
    Ok(Snapshot {
        info,
        arrival: when,
        device,
    })
}
impl ExporterProvider for Provider {
    fn list(&self, inventory: Inventory) -> Result<Vec<PhysicalDevice>> {
        let api = Api::load()?;
        let mut devices = Vec::new();
        let inventory_devices = api.devices()?;
        for info in &inventory_devices {
            if !super::api::unique_identity(&inventory_devices, info) {
                continue;
            }
            if matches!(inventory, Inventory::Shareable)
                && !usb::shareable_class(info.descriptor[usb::device::CLASS])
            {
                continue;
            }
            let when = match arrival(info) {
                Ok(v) => v,
                Err(Error::NotFound | Error::Unsupported) => continue,
                Err(e) => return Err(e),
            };
            let registry = registry(info, when);
            if devices
                .iter()
                .any(|d: &PhysicalDevice| d.registry == registry)
            {
                return Err(Error::Invalid);
            }
            devices.push(PhysicalDevice {
                id: DeviceId(registry),
                registry,
                vendor: usb::u16_at(&info.descriptor, usb::device::VENDOR),
                product: usb::u16_at(&info.descriptor, usb::device::PRODUCT),
                name: None,
            });
        }
        Ok(devices)
    }
    fn inspect(&self, registry: u64) -> Result<Device> {
        let api = Api::load()?;
        let (info, when) = select(&api, registry)?;
        Ok(inspect(&api, info, when, registry)?.device)
    }
    fn storage_plan(&self, registry: u64) -> Result<StoragePlan> {
        let api = Api::load()?;
        let (info, when) = select(&api, registry)?;
        super::storage::plan(info, when)
    }
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport> {
        if capture.generation == 0 {
            return Err(Error::Invalid);
        }
        let api = Api::load()?;
        let (info, when) = select(&api, capture.registry)?;
        let snapshot = inspect(&api, info, when, capture.generation)?;
        capture.validate(&snapshot.device)?;
        let disk = snapshot
            .device
            .is_storage()
            .then(|| super::storage::inspect(&snapshot.info, snapshot.arrival))
            .transpose()?;
        crate::policy::admit(&snapshot.device, disk.is_some())?;
        let device = snapshot.device.clone();
        let budget_clone = budget.clone();
        let backend = exporter::Backend::new(device.clone(), budget, move || {
            Native::open(Arc::clone(&api), snapshot, disk, budget_clone)
        })?;
        Ok(PreparedExport {
            device,
            name: None,
            backend: Box::new(backend),
        })
    }
    fn guidance(&self, _: bool) -> &'static str {
        "Windows export requires the UsbDk capture driver and the KnightBus broker. Capture is temporary; the original driver returns on release. Storage requires a single offline disk. Multiple configurations are unsupported."
    }
}
