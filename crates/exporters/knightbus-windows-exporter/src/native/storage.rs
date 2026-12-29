//! Support a single direct disk child of the selected USB node. Never infer
//! safety from a drive letter, a missing mount point or an empty volume list.
use super::{api::Info, provider};
use knightbus_core::{
    Error, Result,
    platform::{StoragePlan, single_disk},
};
use std::{
    ffi::OsString,
    fs::File,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle},
    ptr,
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::*,
    System::{
        IO::DeviceIoControl,
        Ioctl::{
            DISK_ATTRIBUTE_OFFLINE, GET_DISK_ATTRIBUTES, GUID_DEVINTERFACE_DISK,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
        },
    },
};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Disk {
    interface: OsString,
    arrival: u64,
}

fn interface_path(list: &[u16]) -> Result<OsString> {
    if !list.ends_with(&[0, 0]) {
        return Err(Error::Invalid);
    }
    let path = single_disk(
        list.split(|unit| *unit == 0)
            .filter(|path| !path.is_empty()),
    )?;
    Ok(OsString::from_wide(path))
}

fn disk_child(parent: u32) -> Result<Disk> {
    let mut child = 0;
    let mut sibling = 0;
    let mut id = [0; MAX_DEVICE_ID_LEN as usize];
    let mut length = 0;
    let flags = CM_GET_DEVICE_INTERFACE_LIST_PRESENT;
    // SAFETY: PnP receives writable outputs and the declared capacity of the
    // instance ID buffer. Reject ambiguous, missing or changing device trees.
    unsafe {
        if CM_Get_Child(&mut child, parent, 0) != CR_SUCCESS
            || CM_Get_Sibling(&mut sibling, child, 0) != CR_NO_SUCH_DEVNODE
            || CM_Get_Device_IDW(child, id.as_mut_ptr(), MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS
            || !id.contains(&0)
            || id[0] == 0
            || CM_Get_Device_Interface_List_SizeW(
                &mut length,
                &GUID_DEVINTERFACE_DISK,
                id.as_ptr(),
                flags,
            ) != CR_SUCCESS
            || length == 0
            || length > provider::MAX_PNP_ID_UNITS
        {
            return Err(Error::Unsupported);
        }
    }
    let mut list = vec![0; length as usize];
    // SAFETY: The same terminated instance ID and exact MULTI_SZ capacity
    // are used for the second call. A size change fails the entire selection.
    if unsafe {
        CM_Get_Device_Interface_ListW(
            &GUID_DEVINTERFACE_DISK,
            id.as_ptr(),
            list.as_mut_ptr(),
            length,
            flags,
        )
    } != CR_SUCCESS
    {
        return Err(Error::Unavailable);
    }
    Ok(Disk {
        interface: interface_path(&list)?,
        arrival: provider::node_arrival(child)?,
    })
}

fn identify(info: &Info, arrival: u64) -> Result<Disk> {
    let node = provider::node(info)?;
    if provider::node_arrival(node)? != arrival {
        return Err(Error::NotFound);
    }
    disk_child(node)
}

fn offline(attributes: GET_DISK_ATTRIBUTES, bytes: u32) -> Result<()> {
    if bytes != size_of::<GET_DISK_ATTRIBUTES>() as u32 || attributes.Version != bytes {
        return Err(Error::Invalid);
    }
    if attributes.Attributes & DISK_ATTRIBUTE_OFFLINE == 0 {
        return Err(Error::Denied);
    }
    Ok(())
}

impl Disk {
    fn verify(&self, exclusive: bool) -> Result<File> {
        let mut options = File::options();
        if exclusive {
            // Use a real read handle at handoff. Metadata-only opens are
            // exempt from normal Windows sharing checks. No data is read.
            options.read(true).share_mode(0);
        } else {
            options.access_mode(0);
        }
        let handle = options.open(&self.interface).map_err(|_| Error::Denied)?;
        let mut attributes = GET_DISK_ATTRIBUTES::default();
        let mut bytes = 0;
        // SAFETY: synchronous IOCTL, no input, live handle and correctly
        // sized output object. Only a complete, versioned reply is accepted.
        if unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                IOCTL_DISK_GET_DISK_ATTRIBUTES,
                ptr::null(),
                0,
                (&mut attributes as *mut GET_DISK_ATTRIBUTES).cast(),
                size_of::<GET_DISK_ATTRIBUTES>() as u32,
                &mut bytes,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(Error::Unavailable);
        }
        offline(attributes, bytes)?;
        Ok(handle)
    }

    pub(super) fn claim(&self, info: &Info, arrival: u64) -> Result<File> {
        let guard = self.verify(true)?;
        if identify(info, arrival)? != *self {
            return Err(Error::NotFound);
        }
        Ok(guard)
    }
}

pub(super) fn inspect(info: &Info, arrival: u64) -> Result<Disk> {
    let disk = identify(info, arrival)?;
    disk.verify(false)?;
    Ok(disk)
}

pub(super) fn plan(info: Info, arrival: u64) -> Result<StoragePlan> {
    let disk = inspect(&info, arrival)?;
    Ok(StoragePlan::new(
        disk,
        move || identify(&info, arrival),
        |disk, _| disk.verify(false).map(drop),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_complete_offline_response_allows_capture() {
        let bytes = size_of::<GET_DISK_ATTRIBUTES>() as u32;
        let mut result = GET_DISK_ATTRIBUTES {
            Version: bytes,
            ..Default::default()
        };
        assert_eq!(offline(result, bytes), Err(Error::Denied));
        result.Attributes = DISK_ATTRIBUTE_OFFLINE;
        assert_eq!(offline(result, bytes), Ok(()));
        assert_eq!(offline(result, bytes - 1), Err(Error::Invalid));
        result.Version = 0;
        assert_eq!(offline(result, bytes), Err(Error::Invalid));
    }
    #[test]
    fn only_one_present_disk_interface_is_accepted() {
        let path = |s: &str| interface_path(&s.encode_utf16().collect::<Vec<_>>());
        assert_eq!(path("disk\0\0"), Ok(OsString::from("disk")));
        assert_eq!(path("disk\0"), Err(Error::Invalid));
        assert_eq!(path("\0\0"), Err(Error::NotFound));
        assert_eq!(path("first\0other\0\0"), Err(Error::Unsupported));
    }
}
