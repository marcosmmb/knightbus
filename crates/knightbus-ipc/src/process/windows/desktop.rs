use super::*;
use windows_sys::Win32::System::{Com::CoCreateGuid, StationsAndDesktops::*};

/// Private, noninteractive GUI objects needed by Windows DLL initialization.
/// Create only during single-threaded supervisor startup, before native workers.
pub(super) struct Desktop {
    station: HWINSTA,
    desktop: HDESK,
    pub(super) name: Vec<u16>,
}
impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: unique handles; the process station was restored in new and
        // the supervisor retains this object until its child has been reaped.
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}
impl Desktop {
    pub(super) fn new(user: &str) -> Result<Self> {
        let mut guid = windows_sys::core::GUID::from_u128(0);
        // SAFETY: CoCreateGuid needs no COM apartment and initializes this GUID.
        if unsafe { CoCreateGuid(&mut guid) } < 0 {
            return Err(Error::Unavailable);
        }
        let station_name = format!(
            "KnightBus-{:08x}-{:04x}-{:04x}-{:016x}",
            guid.data1,
            guid.data2,
            guid.data3,
            u64::from_be_bytes(guid.data4)
        );
        let station_name: Vec<u16> = OsStr::new(&station_name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let descriptor = format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)S:(ML;;NW;;;ME)");
        let descriptor: Vec<u16> = OsStr::new(&descriptor)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut security = null_mut();
        // SAFETY: terminated SDDL built from an OS-validated numeric SID.
        if unsafe {
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor.as_ptr(),
                Authorization::SDDL_REVISION_1,
                &mut security,
                null_mut(),
            )
        } == 0
        {
            return Err(Error::Denied);
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security,
            bInheritHandle: 0,
        };
        // SAFETY: reset this thread's last-error state before collision detection.
        unsafe {
            SetLastError(ERROR_SUCCESS);
        }
        // SAFETY: initialized descriptor lives through both creation calls.
        let station =
            unsafe { CreateWindowStationW(station_name.as_ptr(), 0, GENERIC_ALL, &attributes) };
        if station.is_null() {
            // SAFETY: unique LocalAlloc-owned descriptor from conversion above.
            unsafe {
                LocalFree(security);
            }
            return Err(Error::Denied);
        }
        // SAFETY: GetLastError immediately follows successful object creation.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: release only the handles/descriptor acquired above.
            unsafe {
                CloseWindowStation(station);
                LocalFree(security);
            }
            return Err(Error::Denied);
        }
        // SAFETY: the old station is borrowed; restore it on every following path.
        let previous = unsafe { GetProcessWindowStation() };
        // SAFETY: station is a live handle with full access during startup.
        if previous.is_null() || unsafe { SetProcessWindowStation(station) } == 0 {
            // SAFETY: release unique allocations; no station change succeeded.
            unsafe {
                CloseWindowStation(station);
                LocalFree(security);
            }
            return Err(Error::Denied);
        }
        let name: Vec<u16> = OsStr::new("native-worker")
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: names and descriptor live; reserved arguments are null.
        let desktop =
            unsafe { CreateDesktopW(name.as_ptr(), null(), null(), 0, GENERIC_ALL, &attributes) };
        // SAFETY: restore the borrowed process station before any native thread starts.
        let restored = unsafe { SetProcessWindowStation(previous) } != 0;
        // SAFETY: neither creation call retains the supplied descriptor.
        unsafe {
            LocalFree(security);
        }
        if desktop.is_null() || !restored {
            // SAFETY: release only successfully created owned objects.
            unsafe {
                if !desktop.is_null() {
                    CloseDesktop(desktop);
                }
                CloseWindowStation(station);
            }
            return Err(Error::Denied);
        }
        let mut full_name = station_name;
        full_name.pop();
        full_name.push(b'\\' as u16);
        full_name.extend(name);
        Ok(Self {
            station,
            desktop,
            name: full_name,
        })
    }
}
