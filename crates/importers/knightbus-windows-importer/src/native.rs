//! Signed usbip-win2 controller and a bounded, private loopback USB/IP adapter.
use crate::{
    DriverWake,
    backend::Driver,
    channel::{MAX_MESSAGE, ReadFrame},
    driver_abi as abi,
};
use knightbus_core::diagnostics::{self, FailurePhase};
use knightbus_core::{Budget, Buffer, DescriptorSet, Error, Result, topology as usb, usbip};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::windows::io::AsRawSocket,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Devices::DeviceAndDriverInstallation::*,
        Foundation::*,
        Networking::WinSock::*,
        Security::Cryptography::*,
        Storage::FileSystem::*,
        System::{IO::*, Registry::*, Threading::*},
    },
    core::{GUID, w},
};

const INTERFACE: GUID = GUID {
    data1: 0xb4030c06,
    data2: 0xdc5f,
    data3: 0x4fcc,
    data4: [0x87, 0xeb, 0xe5, 0x51, 0x5a, 0x09, 0x35, 0xc0],
};
const MAX_INTERFACE_UNITS: u32 = 16384;
const HARDWARE_ID_UNITS: usize = 512;
const IO_TIMEOUT_MS: u32 = 5000;
const CANCEL_TIMEOUT_MS: u32 = 1000;
const NONCE_BYTES: usize = 15; // 120 random bits, hex fits the driver's bus ID.
const TIMEOUT: Duration = Duration::from_millis(IO_TIMEOUT_MS as u64);

struct Handle(HANDLE);
// SAFETY: Windows handles are movable; each operation retains its own storage.
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Handle owns this non-null OS handle and closes it exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn admission() -> Result<knightbus_ipc::private::AdmissionLock> {
    knightbus_ipc::private::AdmissionLock::acquire(IO_TIMEOUT_MS)
}
struct Io {
    handle: HANDLE,
    overlapped: std::mem::ManuallyDrop<Box<OVERLAPPED>>,
    buffer: std::mem::ManuallyDrop<Buffer>,
    _event: std::mem::ManuallyDrop<Handle>,
    pending: bool,
    ready: Option<usize>,
}
impl Io {
    fn start(
        handle: HANDLE,
        budget: &Budget,
        code: u32,
        input: &[u8],
        output: usize,
    ) -> Result<Self> {
        // SAFETY: Null attributes/name request an unnamed event; the returned handle is checked and owned.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(last_error(FailurePhase::NativeEvent));
        }
        let event = Handle(event);
        let buffer = budget.buffer(input.len().max(output))?;
        let mut io = Self {
            handle,
            overlapped: std::mem::ManuallyDrop::new(Box::new(OVERLAPPED {
                hEvent: event.0,
                ..Default::default()
            })),
            buffer: std::mem::ManuallyDrop::new(buffer),
            _event: std::mem::ManuallyDrop::new(event),
            pending: false,
            ready: None,
        };
        io.buffer.as_mut_slice()[..input.len()].copy_from_slice(input);
        let mut count = 0;
        let bytes = io.buffer.as_mut_slice();
        // SAFETY: METHOD_BUFFERED accepts shared input/output; storage is retained
        // until the overlapped request completes or cancellation is acknowledged.
        let success = unsafe {
            DeviceIoControl(
                handle,
                code,
                bytes.as_ptr().cast(),
                input.len() as u32,
                bytes.as_mut_ptr().cast(),
                output as u32,
                &mut count,
                &mut **io.overlapped,
            )
        };
        if success != 0 {
            io.ready = Some(count as usize);
        // SAFETY: GetLastError reads this thread's result from DeviceIoControl.
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            io.pending = true;
        } else {
            return Err(last_error(FailurePhase::NativeSubmit));
        }
        Ok(io)
    }
    fn poll(&mut self, handle: HANDLE, timeout: u32) -> Result<Option<usize>> {
        if let Some(count) = self.ready.take() {
            return Ok(Some(count));
        }
        if !self.pending {
            return Ok(None);
        }
        let mut count = 0;
        let success =
            // SAFETY: The original handle and pinned OVERLAPPED remain alive; count is writable output storage.
            unsafe { GetOverlappedResultEx(handle, &**self.overlapped, &mut count, timeout, 0) };
        if success != 0 {
            self.pending = false;
            return Ok(Some(count as usize));
        }
        if matches!(
            // SAFETY: GetLastError reads this thread's result from the overlapped query.
            unsafe { GetLastError() },
            ERROR_IO_INCOMPLETE | WAIT_TIMEOUT
        ) {
            return Ok(None);
        }
        self.pending = false;
        Err(last_error(FailurePhase::NativeCompletion))
    }
    fn cancel(&mut self, handle: HANDLE) -> Result<()> {
        if !self.pending {
            return Ok(());
        }
        // SAFETY: The original handle and OVERLAPPED are retained until cancellation is confirmed.
        unsafe {
            CancelIoEx(handle, &**self.overlapped);
        }
        let result = self.poll(handle, CANCEL_TIMEOUT_MS);
        if self.pending {
            Err(Error::Cleanup)
        } else {
            result.map(|_| ()).or(Ok(()))
        }
    }
}

impl Drop for Io {
    fn drop(&mut self) {
        let _ = self.cancel(self.handle);
        if !self.pending {
            // SAFETY: confirmed retirement means the OS no longer owns these addresses.
            unsafe {
                std::mem::ManuallyDrop::drop(&mut self.overlapped);
                std::mem::ManuallyDrop::drop(&mut self.buffer);
                std::mem::ManuallyDrop::drop(&mut self._event);
            }
        }
        // Otherwise keep the OVERLAPPED, event, buffer and budget charged forever.
    }
}

/// One attachment's private listener, stream and controller handle.
pub struct Controller {
    handle: Option<Handle>,
    budget: Option<Budget>,
    stream: Option<TcpStream>,
    listener: Option<TcpListener>,
    reader: Option<Buffer>,
    frame: ReadFrame,
    wake: Option<Arc<DriverWake>>,
    location: Option<[u8; abi::LOCATION_BYTES]>,
    failed: bool,
}
impl Controller {
    /// Native access starts only after core descriptor and budget admission.
    pub fn owned() -> Self {
        Self {
            handle: None,
            budget: None,
            stream: None,
            listener: None,
            reader: None,
            frame: ReadFrame::default(),
            wake: None,
            location: None,
            failed: false,
        }
    }
    fn finish(&mut self, mut io: Io, deadline: Instant) -> Result<Vec<u8>> {
        let handle = self.handle.as_ref().ok_or(Error::State)?.0;
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(IO_TIMEOUT_MS as u128) as u32;
        match io.poll(handle, wait) {
            Ok(Some(count)) if count <= io.buffer.as_slice().len() => {
                Ok(io.buffer.as_slice()[..count].to_vec())
            }
            result => {
                if io.cancel(handle).is_err() {
                    // The OS still owns these addresses. Retain them on a broken
                    // cancellation path and prevent reporting successful cleanup.
                    std::mem::forget(io);
                    self.failed = true;
                    return Err(Error::Cleanup);
                }
                Err(result.err().unwrap_or(Error::Deadline))
            }
        }
    }
    fn transaction(&mut self, code: u32, input: &[u8], output: usize) -> Result<Vec<u8>> {
        if self.failed {
            return Err(Error::Cleanup);
        }
        let io = Io::start(
            self.handle.as_ref().ok_or(Error::State)?.0,
            self.budget.as_ref().ok_or(Error::State)?,
            code,
            input,
            output,
        )?;
        self.finish(io, Instant::now() + TIMEOUT)
    }
    fn devices(&mut self) -> Result<Vec<u8>> {
        let mut input = [0; abi::LIST_HEADER_BYTES];
        abi::put(&mut input, abi::SIZE_OFFSET, abi::LIST_REQUEST_BYTES as u32);
        let bytes = self.transaction(abi::LIST, &input, abi::LIST_BYTES)?;
        let _ = abi::devices(&bytes)?;
        Ok(bytes)
    }
    fn bootstrap(
        &mut self,
        listener: &TcpListener,
        bus: &str,
        descriptors: &DescriptorSet,
        deadline: Instant,
    ) -> Result<()> {
        let mut stream = bootstrap_client(listener, bus, deadline)?;
        let device = descriptors.device();
        let config = descriptors.configuration();
        let reply = usbip::Message::ImportReply {
            status: 0,
            device: Some(Box::new(usbip::Device {
                path: usbip::WireString::new(b"knightbus").map_err(|_| Error::Invalid)?,
                bus_id: usbip::WireString::new(bus.as_bytes()).map_err(|_| Error::Invalid)?,
                bus_number: 0,
                device_number: crate::channel::LOCAL_DEVICE_ID,
                speed: descriptors.speed() as u32,
                vendor_id: usb::u16_at(device, usb::device::VENDOR),
                product_id: usb::u16_at(device, usb::device::PRODUCT),
                device_bcd: usb::u16_at(device, usb::device::BCD),
                class: device[usb::device::CLASS],
                subclass: device[usb::device::SUBCLASS],
                protocol: device[usb::device::PROTOCOL],
                configuration: config[usb::configuration::VALUE],
                configurations: device[usb::device::CONFIGURATIONS],
                interfaces: config[usb::configuration::INTERFACES],
            })),
        };
        let reply = self
            .budget
            .as_ref()
            .unwrap()
            .encode(&reply, usbip::Limits::default())
            .map_err(|_| Error::Exhausted)?;
        write_all_until(&mut stream, reply.as_slice(), deadline)?;
        self.stream = Some(stream);
        Ok(())
    }
}
impl Driver for Controller {
    fn attach(&mut self, descriptors: &DescriptorSet, budget: &Budget) -> Result<()> {
        if self.handle.is_some() {
            return Err(Error::State);
        }
        crate::backend::CAPABILITIES.descriptors(descriptors)?;
        let _admission = admission()?;
        self.handle = Some(Handle(open()?));
        self.budget = Some(budget.clone());
        let devices = self.devices()?;
        abi::admit(
            &devices,
            descriptors.speed(),
            port_capacity(descriptors.speed())?,
        )?;
        const LISTEN_BACKLOG: i32 = 8;
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|_| Error::Unavailable)?;
        let exclusive: i32 = 1;
        // SAFETY: synchronous socket option reads one initialized BOOL-sized integer.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&exclusive as *const i32).cast(),
                size_of::<i32>() as i32,
            )
        } != 0
        {
            return Err(Error::Unavailable);
        }
        let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        socket
            .bind(&address.into())
            .map_err(|_| Error::Unavailable)?;
        socket
            .listen(LISTEN_BACKLOG)
            .map_err(|_| Error::Unavailable)?;
        let listener: TcpListener = socket.into();
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::Unavailable)?;
        let mut nonce = [0; NONCE_BYTES];
        // SAFETY: The system RNG writes exactly the initialized nonce slice; no provider handle is required.
        if unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                nonce.as_mut_ptr(),
                nonce.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } < 0
        {
            return Err(Error::Unavailable);
        }
        let bus: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let service = listener
            .local_addr()
            .map_err(|_| Error::Unavailable)?
            .port()
            .to_string();
        let location = abi::location(&bus, &service)?;
        let request = abi::request(&location, abi::PLUGIN_BYTES);
        self.location = Some(location);
        let deadline = Instant::now() + TIMEOUT;
        let io = Io::start(
            self.handle.as_ref().unwrap().0,
            budget,
            abi::PLUGIN,
            &request,
            abi::PLUGIN_BYTES,
        )?;
        let bootstrap = self.bootstrap(&listener, &bus, descriptors, deadline);
        // Keep the ephemeral port reserved until native cleanup finishes.
        self.listener = Some(listener);
        // Always retire the IOCTL, even if the local handshake failed.
        let result = self.finish(io, deadline);
        bootstrap?;
        let reply = result?;
        if reply.len() != abi::PLUGIN_REPLY_BYTES
            || abi::word(&reply, abi::REQUEST_PORT_OFFSET) == 0
            || abi::word(&reply, abi::REQUEST_PORT_OFFSET) as usize > abi::MAX_PORTS
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn notifications(&mut self, wake: Arc<DriverWake>) -> Result<()> {
        self.reader = Some(
            self.budget
                .as_ref()
                .ok_or(Error::State)?
                .buffer(MAX_MESSAGE)?,
        );
        let socket = self.stream.as_ref().ok_or(Error::State)?.as_raw_socket() as SOCKET;
        // WSAEventSelect keeps this socket nonblocking; the worker owns reads.
        // SAFETY: The live socket and retained event outlive the registered notifications.
        if unsafe {
            WSAEventSelect(
                socket,
                wake.handle() as WSAEVENT,
                (FD_READ | FD_CLOSE) as i32,
            )
        } != 0
        {
            return Err(Error::Unavailable);
        }
        self.wake = Some(wake);
        Ok(())
    }
    fn read(&mut self, output: &mut [u8]) -> Result<usize> {
        let stream = self.stream.as_mut().ok_or(Error::State)?;
        let mut events = WSANETWORKEVENTS::default();
        // SAFETY: Socket and event stay retained; events is writable WSANETWORKEVENTS storage.
        if unsafe {
            WSAEnumNetworkEvents(
                stream.as_raw_socket() as SOCKET,
                self.wake.as_ref().ok_or(Error::State)?.handle() as WSAEVENT,
                &mut events,
            )
        } != 0
        {
            return Err(Error::Unavailable);
        }
        let buffer = self.reader.as_mut().ok_or(Error::State)?;
        loop {
            match stream.read(&mut buffer.as_mut_slice()[self.frame.remaining()]) {
                Ok(0) => return Err(Error::NotFound),
                Ok(count) => {
                    if let Some(length) = self.frame.advance(buffer.as_slice(), count)? {
                        output
                            .get_mut(..length)
                            .ok_or(Error::Invalid)?
                            .copy_from_slice(&buffer.as_slice()[..length]);
                        return Ok(length);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(0),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Unavailable),
            }
        }
    }
    fn write(&mut self, input: &[u8]) -> Result<()> {
        write_all_until(
            self.stream.as_mut().ok_or(Error::State)?,
            input,
            Instant::now() + TIMEOUT,
        )
    }
    fn detach(&mut self) -> Result<()> {
        if self.failed {
            return Err(Error::Cleanup);
        }
        if let Some(location) = self.location {
            let devices = self.devices()?;
            // Match the whole private location before using a global port number.
            if let Some(device) = abi::devices(&devices)?.find(|d| abi::same_location(d, &location))
            {
                let mut request = [0; abi::PLUGOUT_BYTES];
                abi::put(&mut request, abi::SIZE_OFFSET, abi::PLUGOUT_BYTES as u32);
                abi::put(
                    &mut request,
                    abi::REQUEST_PORT_OFFSET,
                    abi::word(device, abi::PORT_OFFSET),
                );
                self.transaction(abi::PLUGOUT, &request, 0)?;
            }
            if let Some(stream) = self.stream.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
            let stop = abi::request(&location, abi::STOP_BYTES);
            self.transaction(abi::STOP, &stop, abi::STOP_BYTES)?;
            let devices = self.devices()?;
            if abi::devices(&devices)?.any(|d| abi::same_location(d, &location)) {
                return Err(Error::Cleanup);
            }
            self.location = None;
        }
        self.listener = None;
        self.reader = None;
        self.wake = None;
        self.handle = None;
        self.budget = None;
        Ok(())
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}
// Candidate deadlines run concurrently; unauthenticated loopback clients cannot
// spend the entire attach budget one serial read timeout at a time.
const MAX_BOOTSTRAP_CANDIDATES: usize = 16;
const BOOTSTRAP_CLIENT_TIMEOUT: Duration = Duration::from_millis(250);
struct BootstrapCandidate {
    stream: TcpStream,
    request: [u8; usbip::IMPORT_REQUEST_BYTES],
    used: usize,
    deadline: Instant,
}
fn bootstrap_client(listener: &TcpListener, bus: &str, deadline: Instant) -> Result<TcpStream> {
    let expected = usbip::Message::ImportRequest(
        usbip::WireString::new(bus.as_bytes()).map_err(|_| Error::Invalid)?,
    );
    let mut candidates = Vec::<BootstrapCandidate>::with_capacity(MAX_BOOTSTRAP_CANDIDATES);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Deadline);
        }
        candidates.retain(|candidate| candidate.deadline > now);
        while candidates.len() < MAX_BOOTSTRAP_CANDIDATES {
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            match listener.accept() {
                Ok((stream, peer)) if peer.ip().is_loopback() => {
                    if stream.set_nonblocking(true).is_err() || stream.set_nodelay(true).is_err() {
                        continue;
                    }
                    candidates.push(BootstrapCandidate {
                        stream,
                        request: [0; usbip::IMPORT_REQUEST_BYTES],
                        used: 0,
                        deadline: deadline.min(Instant::now() + BOOTSTRAP_CLIENT_TIMEOUT),
                    });
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(Error::Unavailable),
            }
        }
        let mut index = 0;
        while index < candidates.len() {
            let candidate = &mut candidates[index];
            let discard = loop {
                if Instant::now() >= candidate.deadline {
                    break true;
                }
                match candidate
                    .stream
                    .read(&mut candidate.request[candidate.used..])
                {
                    Ok(0) => break true,
                    Ok(count) => candidate.used += count,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break false,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                        if Instant::now() >= candidate.deadline {
                            break true;
                        }
                        continue;
                    }
                    Err(_) => break true,
                }
                if candidate.used == candidate.request.len() {
                    if usbip::decode(
                        &candidate.request,
                        usbip::Context::ManagementRequests,
                        usbip::Limits::default(),
                        &mut |_| Ok(()),
                    )
                    .is_ok_and(|(message, used)| {
                        message == expected && used == candidate.request.len()
                    }) {
                        return Ok(candidates.swap_remove(index).stream);
                    }
                    break true;
                }
            };
            if discard {
                candidates.swap_remove(index);
            } else {
                index += 1;
            }
        }
        let next = candidates
            .iter()
            .map(|candidate| candidate.deadline)
            .min()
            .unwrap_or(deadline)
            .min(deadline);
        let mut sockets: Vec<_> = candidates
            .iter()
            .map(|candidate| WSAPOLLFD {
                fd: candidate.stream.as_raw_socket() as SOCKET,
                events: POLLRDNORM,
                revents: 0,
            })
            .collect();
        if candidates.len() < MAX_BOOTSTRAP_CANDIDATES {
            sockets.push(WSAPOLLFD {
                fd: listener.as_raw_socket() as SOCKET,
                events: POLLRDNORM,
                revents: 0,
            });
        }
        let milliseconds = next
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1)
            .min(i32::MAX as u128) as i32;
        // SAFETY: Every descriptor refers to a live socket retained in this scope;
        // the initialized array length is bounded by candidate capacity plus listener.
        if unsafe { WSAPoll(sockets.as_mut_ptr(), sockets.len() as u32, milliseconds) }
            == SOCKET_ERROR
        {
            // SAFETY: Reads this thread's immediately preceding WinSock failure.
            if unsafe { WSAGetLastError() } != WSAEINTR {
                return Err(Error::Unavailable);
            }
        }
    }
}

fn wait_socket(
    socket: &impl AsRawSocket,
    interest: WSAPOLL_EVENT_FLAGS,
    deadline: Instant,
) -> Result<()> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Deadline)?;
        let timeout = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
        let mut descriptor = WSAPOLLFD {
            fd: socket.as_raw_socket() as SOCKET,
            events: interest,
            revents: 0,
        };
        // SAFETY: The caller retains the live socket; descriptor is one initialized writable poll entry.
        let result = unsafe { WSAPoll(&mut descriptor, 1, timeout) };
        if result > 0 {
            // The following read/write reports hangup and socket errors as well.
            return Ok(());
        }
        if result == 0 {
            return Err(Error::Deadline);
        }
        // SAFETY: WSAGetLastError reads this thread's preceding WSAPoll result.
        if unsafe { WSAGetLastError() } != WSAEINTR {
            return Err(Error::Unavailable);
        }
    }
}
fn write_all_until(stream: &mut TcpStream, mut input: &[u8], deadline: Instant) -> Result<()> {
    while !input.is_empty() {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        match stream.write(input) {
            Ok(0) => return Err(Error::NotFound),
            Ok(n) => input = &input[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_socket(stream, POLLWRNORM, deadline)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Ok(())
}
fn port_capacity(speed: usb::Speed) -> Result<usize> {
    fn configured(name: *const u16) -> Result<usize> {
        let mut value = abi::DEFAULT_CLASS_PORTS as u32;
        let mut size = size_of_val(&value) as u32;
        // SAFETY: Registry strings are static and the data/size pointers refer to initialized bounded storage.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!("SYSTEM\\CurrentControlSet\\Services\\usbip2_ude\\Parameters"),
                name,
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        if !matches!(
            status,
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND
        ) {
            return Err(Error::Unavailable);
        }
        // Upstream clamps signed registry values and assigns USB 3 ports first.
        Ok((value as i32).clamp(abi::MIN_CLASS_PORTS as i32, abi::MAX_CLASS_PORTS as i32) as usize)
    }
    let superspeed = configured(w!("NumberOfUsb30Ports"))?;
    if speed as u32 >= usb::Speed::Super as u32 {
        Ok(superspeed)
    } else {
        Ok(configured(w!("NumberOfUsb20Ports"))?.min(abi::MAX_PORTS - superspeed))
    }
}

fn path() -> Result<Vec<u16>> {
    struct Info(HDEVINFO);
    impl Drop for Info {
        fn drop(&mut self) {
            // SAFETY: This RAII owner destroys its valid SetupAPI device-information set once.
            unsafe {
                SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    // SAFETY: owned SetupAPI set; every variable output is bounded before use.
    // SAFETY: Each SetupAPI output is initialized and size-checked; aligned bounded buffers and RAII handles outlive calls.
    unsafe {
        let set = SetupDiGetClassDevsW(
            &INTERFACE,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_DEVICEINTERFACE | DIGCF_PRESENT,
        );
        if set == INVALID_HANDLE_VALUE as HDEVINFO {
            return Err(last_error(FailurePhase::NativeEnumeration));
        }
        let set = Info(set);
        let mut result = None;
        let mut index = 0;
        loop {
            let mut interface = SP_DEVICE_INTERFACE_DATA {
                cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInterfaces(set.0, ptr::null(), &INTERFACE, index, &mut interface)
                == 0
            {
                if GetLastError() == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(last_error(FailurePhase::NativeEnumeration));
            }
            index += 1;
            let mut count = 0;
            let mut device = SP_DEVINFO_DATA {
                cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            SetupDiGetDeviceInterfaceDetailW(
                set.0,
                &interface,
                ptr::null_mut(),
                0,
                &mut count,
                &mut device,
            );
            if count < size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32
                || count > MAX_INTERFACE_UNITS * size_of::<u16>() as u32
            {
                return Err(Error::Invalid);
            }
            // usize storage provides the alignment required by the native structure.
            let mut detail = vec![0usize; (count as usize).div_ceil(size_of::<usize>())];
            let pointer = detail
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            (*pointer).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(
                set.0,
                &interface,
                pointer,
                count,
                &mut count,
                &mut device,
            ) == 0
            {
                return Err(last_error(FailurePhase::NativeEnumeration));
            }
            let mut hardware = [0u16; HARDWARE_ID_UNITS];
            let mut kind = 0;
            if SetupDiGetDeviceRegistryPropertyW(
                set.0,
                &device,
                SPDRP_HARDWAREID,
                &mut kind,
                hardware.as_mut_ptr().cast(),
                size_of_val(&hardware) as u32,
                ptr::null_mut(),
            ) == 0
            {
                return Err(last_error(FailurePhase::NativeEnumeration));
            }
            if !hardware.split(|c| *c == 0).any(|id| {
                String::from_utf16_lossy(id).eq_ignore_ascii_case("ROOT\\USBIP_WIN2\\UDE")
            }) {
                continue;
            }
            let path_offset = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
            let units = (count as usize - path_offset) / size_of::<u16>();
            let path = std::slice::from_raw_parts((*pointer).DevicePath.as_ptr(), units);
            let end = path.iter().position(|c| *c == 0).ok_or(Error::Invalid)?;
            if end == 0 || result.is_some() {
                return Err(Error::State);
            }
            result = Some(path[..=end].to_vec());
        }
        result.ok_or(Error::NotFound)
    }
}
fn open() -> Result<HANDLE> {
    let path = path()?;
    // SAFETY: validated terminated PnP path; shared controller with per-operation overlapped storage.
    // SAFETY: The validated UTF-16 path is NUL-terminated and the returned handle is checked before ownership.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(last_error(FailurePhase::NativeOpen))
    } else {
        Ok(handle)
    }
}
/// Check for a running UDE controller without attaching or changing a device.
pub fn driver_staged() -> Result<bool> {
    match path() {
        Ok(_) => Ok(true),
        Err(Error::NotFound) => Ok(false),
        Err(e) => Err(e),
    }
}
fn last_error(phase: FailurePhase) -> Error {
    // SAFETY: GetLastError reads only the calling thread's last Win32 error.
    let code = unsafe { GetLastError() };
    let public = match code {
        ERROR_ACCESS_DENIED => Error::Denied,
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED => Error::NotFound,
        ERROR_OPERATION_ABORTED => Error::Cancelled,
        ERROR_NOT_ENOUGH_MEMORY => Error::Exhausted,
        ERROR_INVALID_PARAMETER | ERROR_INSUFFICIENT_BUFFER | ERROR_INVALID_USER_BUFFER => {
            Error::Invalid
        }
        ERROR_TIMEOUT | ERROR_SEM_TIMEOUT => Error::Deadline,
        _ => Error::Unavailable,
    };
    diagnostics::native_failure(phase, Some(i64::from(code)), public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_loopback_clients_do_not_abort_driver_bootstrap() {
        let budget = Budget::new(knightbus_core::ResourceLimits {
            bytes: MAX_MESSAGE,
            requests: 1,
        });
        let device = [18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1];
        let config = [
            9, 2, 25, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 0xff, 0, 0, 0, 7, 5, 0x81, 3, 8, 0, 1,
        ];
        let descriptors =
            DescriptorSet::new(&budget, &device, &config, &[], usb::Speed::High).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut controller = Controller::owned();
            controller.budget = Some(budget);
            controller.bootstrap(
                &listener,
                "expected",
                &descriptors,
                Instant::now() + TIMEOUT,
            )
        });
        // More than two batches would exhaust the old serial 250 ms waits.
        let silent: Vec<_> = (0..MAX_BOOTSTRAP_CANDIDATES * 2)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        for bus in [b"intruder".as_slice(), b"expected".as_slice()] {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let request = usbip::Message::ImportRequest(usbip::WireString::new(bus).unwrap());
            stream
                .write_all(
                    &usbip::encode(&request, usbip::Limits::default(), &mut |_| Ok(())).unwrap(),
                )
                .unwrap();
            if bus == b"intruder" {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 0);
            } else {
                let mut reply = [0; usbip::IMPORT_REPLY_BYTES];
                stream.read_exact(&mut reply).unwrap();
                assert!(matches!(
                    usbip::decode(
                        &reply,
                        usbip::Context::ManagementReplies,
                        usbip::Limits::default(),
                        &mut |_| Ok(())
                    )
                    .unwrap()
                    .0,
                    usbip::Message::ImportReply { status: 0, .. }
                ));
            }
        }
        drop(silent);
        assert_eq!(worker.join().unwrap(), Ok(()));
    }
}
