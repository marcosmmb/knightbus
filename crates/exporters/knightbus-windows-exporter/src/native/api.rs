//! UsbDkHelper 1.0 C ABI (upstream UsbDkData.h/UsbDkHelper.h, Apache-2.0).
//! Only the installed System32 library is loaded; never search PATH or CWD.
use knightbus_core::{Error, Result};
use std::{ptr, sync::Arc};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{IO::OVERLAPPED, LibraryLoader::*},
    },
    core::w,
};
pub(super) const ID_UNITS: usize = 200; // Windows MAX_DEVICE_ID_LEN.
const MAX_DEVICES: usize = 1024;
#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub(super) struct DeviceId {
    pub device: [u16; ID_UNITS],
    pub instance: [u16; ID_UNITS],
}
#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Info {
    pub id: DeviceId,
    pub filter: u64,
    pub port: u64,
    pub speed: u64,
    pub descriptor: [u8; knightbus_usb::device::BYTES],
}
#[repr(C)]
struct ConfigRequest {
    id: DeviceId,
    index: u64,
}
#[repr(C)]
#[derive(Default)]
pub(super) struct Packet {
    pub actual: u64,
    pub status: u64,
}
#[repr(C)]
#[derive(Default)]
pub(super) struct Request {
    pub endpoint: u64,
    pub buffer: u64,
    pub length: u64,
    pub kind: u64,
    pub packet_count: u64,
    pub packet_lengths: u64,
    pub actual: u64,
    pub status: u64,
    pub packet_results: u64,
}
#[repr(u64)]
pub(super) enum Kind {
    Control,
    Bulk,
    Interrupt,
    Isochronous,
}
#[repr(u64)]
pub(super) enum Speed {
    Low = 1,
    Full = 2,
    High = 3,
    Super = 4,
}
pub(super) const TRANSFER_FAILED: i32 = 0;
pub(super) const TRANSFER_COMPLETE: i32 = 1;
pub(super) const TRANSFER_PENDING: i32 = 2;

type List = unsafe extern "C" fn(*mut *mut Info, *mut u32) -> i32;
type FreeList = unsafe extern "C" fn(*mut Info);
type Config = unsafe extern "C" fn(*const ConfigRequest, *mut *mut u8, *mut u32) -> i32;
type FreeConfig = unsafe extern "C" fn(*mut u8);
pub(super) type Start = unsafe extern "C" fn(*const DeviceId) -> HANDLE;
pub(super) type Stop = unsafe extern "C" fn(HANDLE) -> i32;
pub(super) type SystemHandle = unsafe extern "C" fn(HANDLE) -> HANDLE;
pub(super) type Pipe = unsafe extern "C" fn(HANDLE, *mut Request, *mut OVERLAPPED) -> i32;
pub(super) type Reset = unsafe extern "C" fn(HANDLE, u64) -> i32;
pub(super) type Alternate = unsafe extern "C" fn(HANDLE, u64, u64) -> i32;
struct Library(HMODULE);
// SAFETY: loaded code is immutable and Windows manages concurrent module use.
unsafe impl Send for Library {}
// SAFETY: FreeLibrary runs only after the last API owner retires.
unsafe impl Sync for Library {}
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the loader reference is owned and released exactly once.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
pub(super) struct Api {
    _library: Library,
    list: List,
    free_list: FreeList,
    config: Config,
    free_config: FreeConfig,
    pub start: Start,
    pub stop: Stop,
    pub system: SystemHandle,
    pub read: Pipe,
    pub write: Pipe,
    pub reset: Reset,
    pub alternate: Alternate,
}
impl Api {
    pub fn load() -> Result<Arc<Self>> {
        // SAFETY: constant terminated name, restricted to Windows' protected system directory.
        let module = unsafe {
            LoadLibraryExW(
                w!("UsbDkHelper.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(Error::Unavailable);
        }
        let library = Library(module);
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                // SAFETY: this pinned public ABI symbol remains live through the owned Library.
                let raw = unsafe {
                    // SAFETY: module is owned and the symbol name is terminated.
                    GetProcAddress(module, concat!("UsbDk_", $name, "\0").as_ptr())
                }
                .ok_or(Error::Unsupported)?;
                // SAFETY: each explicit signature matches UsbDkHelper.h's C declaration.
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(raw) }
            }};
        }
        Ok(Arc::new(Self {
            list: symbol!("GetDevicesList", List),
            free_list: symbol!("ReleaseDevicesList", FreeList),
            config: symbol!("GetConfigurationDescriptor", Config),
            free_config: symbol!("ReleaseConfigurationDescriptor", FreeConfig),
            start: symbol!("StartRedirect", Start),
            stop: symbol!("StopRedirect", Stop),
            system: symbol!("GetRedirectorSystemHandle", SystemHandle),
            read: symbol!("ReadPipe", Pipe),
            write: symbol!("WritePipe", Pipe),
            reset: symbol!("ResetPipe", Reset),
            alternate: symbol!("SetAltsetting", Alternate),
            _library: library,
        }))
    }
    pub fn devices(&self) -> Result<Vec<Info>> {
        let mut raw = ptr::null_mut();
        let mut count = 0;
        // SAFETY: writable outputs, paired below with the matching release API.
        if unsafe { (self.list)(&mut raw, &mut count) } == 0 {
            return Err(last_error());
        }
        let result = if count as usize > MAX_DEVICES || (raw.is_null() && count != 0) {
            Err(Error::Exhausted)
        } else if count == 0 {
            Ok(Vec::new())
        } else {
            // SAFETY: successful API returned count contiguous native entries.
            Ok(unsafe { std::slice::from_raw_parts(raw, count as usize) }.to_vec())
        };
        if !raw.is_null() {
            // SAFETY: allocated by GetDevicesList, no references remain.
            unsafe {
                (self.free_list)(raw);
            }
        }
        result
    }
    pub fn configuration(&self, id: &DeviceId, index: u64) -> Result<Vec<u8>> {
        let request = ConfigRequest {
            id: id.clone(),
            index,
        };
        let mut raw = ptr::null_mut();
        let mut length = 0;
        // SAFETY: valid input and writable outputs, with the matching release below.
        if unsafe { (self.config)(&request, &mut raw, &mut length) } == 0 {
            return Err(last_error());
        }
        let result = if raw.is_null()
            || length as usize > knightbus_usb::MAX_CONFIGURATION
            || (length as usize) < knightbus_usb::configuration::BYTES
        {
            Err(Error::Invalid)
        } else {
            // SAFETY: the successful call returned length readable bytes.
            Ok(unsafe { std::slice::from_raw_parts(raw, length as usize) }.to_vec())
        };
        if !raw.is_null() {
            // SAFETY: no borrowed native descriptor storage escapes this method.
            unsafe {
                (self.free_config)(raw);
            }
        }
        result
    }
}
// StartRedirect accepts only the raw device/instance IDs, not the hub/port.
// Never advertise a selection that the capture API cannot uniquely address.
pub(super) fn unique_identity(devices: &[Info], selected: &Info) -> bool {
    let mut matches = devices.iter().filter(|i| i.id == selected.id);
    matches.next() == Some(selected) && matches.next().is_none()
}
pub(super) fn last_error() -> Error {
    // SAFETY: this thread's immediately preceding native error.
    match unsafe { GetLastError() } {
        ERROR_ACCESS_DENIED => Error::Denied,
        ERROR_FILE_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED | ERROR_NO_SUCH_DEVICE => Error::NotFound,
        ERROR_NOT_ENOUGH_MEMORY | ERROR_BUSY | ERROR_SHARING_VIOLATION => Error::Exhausted,
        ERROR_OPERATION_ABORTED => Error::Cancelled,
        ERROR_SEM_TIMEOUT | WAIT_TIMEOUT => Error::Deadline,
        _ => Error::Unavailable,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_bus_ids_cannot_capture_a_different_hub_port() {
        let first = Info {
            id: DeviceId {
                device: [0; ID_UNITS],
                instance: [0; ID_UNITS],
            },
            filter: 1,
            port: 1,
            speed: 3,
            descriptor: [0; knightbus_usb::device::BYTES],
        };
        let mut second = first.clone();
        second.filter = 2;
        assert!(unique_identity(std::slice::from_ref(&first), &first));
        assert!(!unique_identity(&[first.clone(), second.clone()], &first));
        assert!(!unique_identity(&[first.clone(), second.clone()], &second));
        assert!(!unique_identity(&[], &first));
    }
    #[test]
    fn native_abi_layout_matches_the_x64_driver() {
        assert_eq!(size_of::<DeviceId>(), 800);
        assert_eq!(size_of::<Info>(), 848);
        assert_eq!(size_of::<ConfigRequest>(), 808);
        assert_eq!(size_of::<Request>(), 72);
        assert_eq!(std::mem::offset_of!(Request, actual), 48);
        assert_eq!(size_of::<Packet>(), 16);
    }
}
