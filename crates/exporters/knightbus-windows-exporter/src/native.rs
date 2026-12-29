//! Exclusive UsbDk capture with overlapped request owners retained until retirement.
mod api;
mod provider;
mod storage;
use crate::{CAPABILITIES, SLOTS, policy};
use api::{Api, Kind};
use knightbus_core::{
    exporter::{ControlError, Driver, InterfaceDriver, SubmitError},
    *,
};
use knightbus_usb as usb;
pub use provider::Provider;
use provider::Snapshot;
use std::{
    collections::BTreeMap,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::Waker,
    thread::JoinHandle,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{IO::*, Threading::*},
};

const EVENT_INTERVAL_MS: u32 = 100;
const RETIRE_INTERVAL: Duration = Duration::from_millis(1);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const NATIVE_OWNER_BYTES: usize = 64 * 1024;
const NATIVE_REQUEST_BYTES: usize = 4096;
const DESCRIPTOR_TYPE_SHIFT: u16 = 8;

struct Handle(HANDLE);
// SAFETY: event handles may be used on multiple threads; Arc retains them while waiting.
unsafe impl Send for Handle {}
// SAFETY: Windows synchronizes event signaling and waits internally.
unsafe impl Sync for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this is the only owned reference to the kernel handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
impl Handle {
    fn event() -> Result<Self> {
        // SAFETY: unnamed manual-reset event, valid nullable attributes/name.
        let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if h.is_null() {
            Err(api::last_error())
        } else {
            Ok(Self(h))
        }
    }
    fn signal(&self) {
        // SAFETY: owned live event.
        unsafe {
            SetEvent(self.0);
        }
    }
}
struct Event {
    handle: Handle,
    notified: AtomicBool,
}
struct Watch {
    changed: Handle,
    events: Mutex<Vec<Arc<Event>>>,
    wake: Mutex<Option<Waker>>,
    stop: AtomicBool,
    removed: AtomicBool,
}
impl Watch {
    fn notify(&self) {
        if let Some(w) = &*self.wake.lock().unwrap() {
            w.wake_by_ref();
        }
    }
    fn register(&self, event: Arc<Event>) {
        self.events.lock().unwrap().push(event);
        self.changed.signal();
    }
    fn remove(&self, event: &Arc<Event>) {
        self.events
            .lock()
            .unwrap()
            .retain(|e| !Arc::ptr_eq(e, event));
        self.changed.signal();
    }
    fn run(&self, api: Arc<Api>, info: api::Info) {
        while !self.stop.load(Ordering::Acquire) {
            let events = {
                let events = self.events.lock().unwrap();
                // SAFETY: resetting under the registration lock prevents losing a change.
                unsafe {
                    ResetEvent(self.changed.0);
                }
                events
                    .iter()
                    .filter(|e| !e.notified.load(Ordering::Acquire))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let handles: Vec<_> = std::iter::once(self.changed.0)
                .chain(events.iter().map(|e| e.handle.0))
                .collect();
            // SAFETY: <= MAXIMUM_WAIT_OBJECTS live handles retained by this snapshot.
            let code = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, EVENT_INTERVAL_MS)
            };
            if code > WAIT_OBJECT_0 && code < WAIT_OBJECT_0 + handles.len() as u32 {
                events[(code - WAIT_OBJECT_0 - 1) as usize]
                    .notified
                    .store(true, Ordering::Release);
                self.notify();
            } else if code == WAIT_TIMEOUT {
                // UsbDk keeps captured devices in its inventory, including while idle.
                if !api
                    .devices()
                    .is_ok_and(|devices| devices.iter().any(|i| i == &info))
                {
                    self.removed.store(true, Ordering::Release);
                    self.notify();
                }
            } else if code == WAIT_FAILED {
                self.removed.store(true, Ordering::Release);
                self.notify();
                break;
            }
        }
    }
}
struct Redirect {
    api: Arc<Api>,
    handle: HANDLE,
    system: HANDLE,
}
impl Redirect {
    fn stop(&mut self) -> Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        // SAFETY: UsbDk handle is exclusively owned; all pending I/O has retired.
        if unsafe { (self.api.stop)(self.handle) } == 0 {
            return Err(Error::Cleanup);
        }
        self.handle = ptr::null_mut();
        self.system = ptr::null_mut();
        Ok(())
    }
}
impl Drop for Redirect {
    fn drop(&mut self) {
        if self.stop().is_err() {
            // An unavailable driver cannot confirm return-to-system. Retain its
            // opaque owner and module instead of retrying through an unloaded DLL.
            std::mem::forget(self.api.clone());
        }
    }
}
struct Io {
    request: Box<api::Request>,
    overlapped: Box<OVERLAPPED>,
    event: Arc<Event>,
    buffer: Buffer,
    lengths: Vec<u64>,
    results: Vec<api::Packet>,
    terminal: bool,
    os_status: i32,
    _credit: MemoryReservation,
}
impl Io {
    fn new(budget: &Budget, bytes: usize, packets: usize) -> Result<Self> {
        let credit = budget.reserve_memory(
            NATIVE_REQUEST_BYTES + packets * (size_of::<u64>() + size_of::<api::Packet>()),
        )?;
        let event = Arc::new(Event {
            handle: Handle::event()?,
            notified: AtomicBool::new(false),
        });
        let overlapped = Box::new(OVERLAPPED {
            hEvent: event.handle.0,
            ..Default::default()
        });
        Ok(Self {
            request: Box::default(),
            overlapped,
            event,
            buffer: budget.buffer(bytes)?,
            lengths: vec![0; packets],
            results: (0..packets).map(|_| api::Packet::default()).collect(),
            terminal: true,
            os_status: 0,
            _credit: credit,
        })
    }
    fn start(&mut self, redirect: &Redirect, input: bool) -> Result<()> {
        self.request.buffer = self.buffer.as_mut_slice().as_mut_ptr() as usize as u64;
        self.request.length = self.buffer.as_slice().len() as u64;
        self.request.packet_count = self.lengths.len() as u64;
        if !self.lengths.is_empty() {
            self.request.packet_lengths = self.lengths.as_mut_ptr() as usize as u64;
            self.request.packet_results = self.results.as_mut_ptr() as usize as u64;
        }
        let call = if input {
            redirect.api.read
        } else {
            redirect.api.write
        };
        // SAFETY: boxed ABI structures and all referenced arrays remain pinned
        // until GetOverlappedResult confirms terminal completion, including cancellation.
        let result = unsafe { call(redirect.handle, &mut *self.request, &mut *self.overlapped) };
        match result {
            api::TRANSFER_COMPLETE => Ok(()),
            api::TRANSFER_PENDING => {
                self.terminal = false;
                Ok(())
            }
            api::TRANSFER_FAILED => Err(api::last_error()),
            _ => Err(Error::Internal),
        }
    }
    fn poll(&mut self, redirect: &Redirect) -> bool {
        if self.terminal {
            return true;
        }
        let mut bytes = 0;
        // SAFETY: live system handle and original pinned OVERLAPPED.
        if unsafe { GetOverlappedResult(redirect.system, &*self.overlapped, &mut bytes, 0) } != 0 {
            self.terminal = true;
        } else {
            // SAFETY: immediately preceding call's thread-local error.
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_INCOMPLETE {
                return false;
            }
            self.terminal = true;
            self.os_status = match code {
                ERROR_OPERATION_ABORTED => usbip::status::CANCELLED,
                ERROR_DEVICE_NOT_CONNECTED | ERROR_NO_SUCH_DEVICE => usbip::status::NO_DEVICE,
                ERROR_SEM_TIMEOUT => usbip::status::TIMED_OUT,
                _ => usbip::status::IO,
            };
        }
        true
    }
    fn cancel(&self, redirect: &Redirect) -> Result<()> {
        if self.terminal {
            return Ok(());
        }
        // SAFETY: cancellation targets this exact OVERLAPPED; ownership is retained.
        if unsafe { CancelIoEx(redirect.system, &*self.overlapped) } == 0 {
            // SAFETY: this thread's cancellation result. NOT_FOUND can race completion.
            if unsafe { GetLastError() } != ERROR_NOT_FOUND {
                return Err(api::last_error());
            }
        }
        Ok(())
    }
    fn status(&self) -> i32 {
        if self.os_status == 0 {
            policy::status(self.request.status)
        } else {
            self.os_status
        }
    }
}
struct Pending {
    id: TransferId,
    transfer: Transfer,
    io: Io,
}
/// One interface under exclusive device capture.
pub struct NativeInterface {
    api: Arc<Api>,
    handle: HANDLE,
    setting: Interface,
    index: u64,
    alternates: Vec<u8>,
}
impl InterfaceDriver for NativeInterface {
    fn select_alternate(&mut self, setting: &Interface) -> std::result::Result<(), ControlError> {
        // SAFETY: parent capture owns the live handle and the core drained this interface.
        if unsafe {
            (self.api.alternate)(
                self.handle,
                self.index,
                self.alternates
                    .iter()
                    .position(|&a| a == setting.alternate)
                    .ok_or(Error::Invalid)? as u64,
            )
        } == 0
        {
            return Err(api::last_error().into());
        }
        self.setting = setting.clone();
        Ok(())
    }
    fn clear_halt(&mut self, address: u8) -> std::result::Result<(), ControlError> {
        // SAFETY: the core validated and drained the addressed pipe.
        if unsafe { (self.api.reset)(self.handle, u64::from(address)) } == 0 {
            return Err(api::last_error().into());
        }
        Ok(())
    }
}
/// Native owner, created on the shared exporter worker only after authorization.
pub struct Native {
    redirect: Redirect,
    snapshot: Snapshot,
    budget: Budget,
    interfaces: BTreeMap<u8, NativeInterface>,
    pending: Vec<Pending>,
    watch: Arc<Watch>,
    worker: Option<JoinHandle<()>>,
    _credit: MemoryReservation,
}
impl Native {
    fn open(
        api: Arc<Api>,
        snapshot: Snapshot,
        disk: Option<storage::Disk>,
        budget: Budget,
    ) -> Result<Self> {
        policy::admit(&snapshot.device, disk.is_some())?;
        if provider::arrival(&snapshot.info)? != snapshot.arrival
            || !api::unique_identity(&api.devices()?, &snapshot.info)
        {
            return Err(Error::NotFound);
        }
        let credit =
            budget.reserve_memory(NATIVE_OWNER_BYTES + snapshot.device.storage_bytes()?)?;
        // Keep the verified offline disk handle through the UsbDk handoff.
        let _claim = disk
            .map(|d| d.claim(&snapshot.info, snapshot.arrival))
            .transpose()?;
        // SAFETY: exact selected native identity; this call temporarily detaches its local driver.
        let handle = unsafe { (api.start)(&snapshot.info.id) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(api::last_error());
        }
        let mut redirect = Redirect {
            api,
            handle,
            system: ptr::null_mut(),
        };
        // SAFETY: borrowed system handle remains live through the owned UsbDk redirect.
        redirect.system = unsafe { (redirect.api.system)(handle) };
        if redirect.system.is_null() || redirect.system == INVALID_HANDLE_VALUE {
            return Err(Error::Unavailable);
        }
        let watch = Arc::new(Watch {
            changed: Handle::event()?,
            events: Mutex::new(Vec::with_capacity(SLOTS)),
            wake: Mutex::new(None),
            stop: AtomicBool::new(false),
            removed: AtomicBool::new(false),
        });
        let mut owner = Self {
            redirect,
            snapshot,
            budget,
            interfaces: BTreeMap::new(),
            pending: Vec::with_capacity(SLOTS),
            watch,
            worker: None,
            _credit: credit,
        };
        // Re-read descriptors through the captured handle before publishing it.
        let raw = owner.descriptor(usb::device::TYPE, 0, usb::device::BYTES)?;
        if raw != owner.snapshot.info.descriptor {
            return Err(Error::NotFound);
        }
        let config = owner
            .redirect
            .api
            .configuration(&owner.snapshot.info.id, 0)?;
        if descriptors::configuration(&config)? != owner.snapshot.device.configurations[0]
            || owner.descriptor(usb::configuration::TYPE, 0, config.len())? != config
        {
            return Err(Error::NotFound);
        }
        let configuration = owner.snapshot.device.configurations[0].clone();
        owner
            .configure(Some(&configuration))
            .map_err(|_| Error::Unavailable)?;
        let watch = owner.watch.clone();
        let api = owner.redirect.api.clone();
        let info = owner.snapshot.info.clone();
        owner.worker = Some(
            std::thread::Builder::new()
                .name("windows-usb-events".into())
                .spawn(move || watch.run(api, info))
                .map_err(|_| Error::Unavailable)?,
        );
        Ok(owner)
    }
    fn descriptor(&self, kind: u8, index: u8, bytes: usize) -> Result<Vec<u8>> {
        let mut io = Io::new(&self.budget, usb::SETUP_SIZE + bytes, 0)?;
        let setup = &mut io.buffer.as_mut_slice()[..usb::SETUP_SIZE];
        setup[usb::SETUP_TYPE] = usb::DIRECTION_IN;
        setup[usb::SETUP_REQUEST] = usb::GET_DESCRIPTOR;
        setup[usb::SETUP_VALUE..usb::SETUP_VALUE + size_of::<u16>()].copy_from_slice(
            &((u16::from(kind) << DESCRIPTOR_TYPE_SHIFT) | u16::from(index)).to_le_bytes(),
        );
        setup[usb::SETUP_LENGTH..].copy_from_slice(&(bytes as u16).to_le_bytes());
        io.request.kind = Kind::Control as u64;
        io.start(&self.redirect, true)?;
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        while !io.poll(&self.redirect) {
            if Instant::now() >= deadline {
                let _ = io.cancel(&self.redirect);
            }
            std::thread::sleep(RETIRE_INTERVAL);
        }
        if io.status() != 0 || io.request.actual != bytes as u64 {
            return Err(Error::Unavailable);
        }
        Ok(io.buffer.as_slice()[usb::SETUP_SIZE..].to_vec())
    }
    fn storage(&self, transfer: &Transfer) -> Result<Io> {
        let control = transfer.header().endpoint == 0;
        let count = transfer.layout().len();
        if count > 0
            && (transfer.header().transfer_flags & usbip::ISO_ASAP == 0
                || transfer.header().start_frame != 0)
        {
            return Err(Error::Unsupported);
        }
        let offset = if control { usb::SETUP_SIZE } else { 0 };
        let bytes = if count == 0 {
            transfer.buffer().len() + offset
        } else {
            transfer.layout().iter().map(|p| p.length as usize).sum()
        };
        let mut io = Io::new(&self.budget, bytes, count)?;
        io.request.endpoint = u64::from(
            transfer.header().endpoint
                | if !control && transfer.header().direction == usbip::Direction::In {
                    u32::from(usb::DIRECTION_IN)
                } else {
                    0
                },
        );
        io.request.kind = if control {
            Kind::Control
        } else {
            match self
                .endpoint(io.request.endpoint as u8)
                .ok_or(Error::NotFound)?
                .kind
            {
                TransferKind::Bulk => Kind::Bulk,
                TransferKind::Interrupt => Kind::Interrupt,
                TransferKind::Isochronous => Kind::Isochronous,
                _ => return Err(Error::Invalid),
            }
        } as u64;
        if control {
            io.buffer.as_mut_slice()[..offset].copy_from_slice(&transfer.header().setup);
        }
        if count == 0 {
            if transfer.header().direction == usbip::Direction::Out {
                io.buffer.as_mut_slice()[offset..].copy_from_slice(transfer.buffer());
            }
        } else {
            policy::pack_iso(transfer, io.buffer.as_mut_slice(), &mut io.lengths)?;
        }
        Ok(io)
    }
}
impl Driver for Native {
    type Interface = NativeInterface;
    const CAPABILITIES: Capabilities = CAPABILITIES;
    fn configuration(&self) -> u8 {
        self.snapshot.device.wire.configuration
    }
    fn interface(&mut self, number: u8) -> Result<&mut NativeInterface> {
        self.interfaces.get_mut(&number).ok_or(Error::NotFound)
    }
    fn configure(
        &mut self,
        configuration: Option<&Configuration>,
    ) -> std::result::Result<(), ControlError> {
        let selected = configuration.ok_or(Error::Unsupported)?;
        if selected.value != self.configuration() {
            return Err(Error::Unsupported.into());
        }
        // UsbDk has already selected its sole configuration. Re-selecting it
        // resets all interfaces to alternate zero using the supported native API.
        for (index, setting) in selected
            .interfaces
            .iter()
            .filter(|i| i.alternate == 0)
            .enumerate()
        {
            let mut native = NativeInterface {
                api: self.redirect.api.clone(),
                handle: self.redirect.handle,
                setting: setting.clone(),
                index: index as u64,
                alternates: selected
                    .interfaces
                    .iter()
                    .filter(|i| i.number == setting.number)
                    .map(|i| i.alternate)
                    .collect(),
            };
            native.select_alternate(setting)?;
            self.interfaces.insert(setting.number, native);
        }
        Ok(())
    }
    fn set_waker(&mut self, waker: Waker) {
        *self.watch.wake.lock().unwrap() = Some(waker);
        self.watch.notify();
    }
    fn endpoint(&self, address: u8) -> Option<Endpoint> {
        self.interfaces
            .values()
            .flat_map(|i| &i.setting.endpoints)
            .find(|e| e.address == address)
            .cloned()
    }
    fn submit(
        &mut self,
        id: TransferId,
        transfer: Transfer,
    ) -> std::result::Result<(), (SubmitError, Transfer)> {
        if self.pending.len() >= SLOTS {
            return Err((SubmitError::Busy, transfer));
        }
        let mut io = match self.storage(&transfer) {
            Ok(io) => io,
            Err(e) => return Err((SubmitError::Failed(e), transfer)),
        };
        if let Err(error) = io.start(
            &self.redirect,
            transfer.header().direction == usbip::Direction::In,
        ) {
            return Err((SubmitError::Failed(error), transfer));
        }
        self.watch.register(io.event.clone());
        if io.terminal {
            self.watch.notify();
        }
        self.pending.push(Pending { id, transfer, io });
        Ok(())
    }
    fn cancel(&mut self, id: TransferId) -> Result<()> {
        if let Some(p) = self.pending.iter().find(|p| p.id == id) {
            p.io.cancel(&self.redirect)?;
        }
        Ok(())
    }
    fn completion(&mut self) -> Option<(TransferId, Completion)> {
        let i = self
            .pending
            .iter_mut()
            .position(|p| p.io.poll(&self.redirect))?;
        let Pending {
            id,
            mut transfer,
            io,
        } = self.pending.swap_remove(i);
        self.watch.remove(&io.event);
        let mut status = io.status();
        let mut actual_length = 0;
        if transfer.layout().is_empty() {
            match policy::length(io.request.actual, transfer.buffer().len()) {
                Ok(length) => {
                    actual_length = length as u32;
                    if transfer.header().direction == usbip::Direction::In {
                        let offset = if transfer.header().endpoint == 0 {
                            usb::SETUP_SIZE
                        } else {
                            0
                        };
                        transfer.buffer_mut()[..length]
                            .copy_from_slice(&io.buffer.as_slice()[offset..offset + length]);
                    }
                }
                Err(_) => status = usbip::status::OVERFLOW,
            }
        } else {
            actual_length = policy::finish_iso(
                &mut transfer,
                io.buffer.as_slice(),
                io.results.iter().map(|p| (p.actual, p.status)),
                io.os_status,
            );
        }
        if status == usbip::status::NO_DEVICE {
            self.watch.removed.store(true, Ordering::Release);
        }
        Some((
            id,
            Completion {
                transfer,
                status,
                actual_length,
                start_frame: 0,
            },
        ))
    }
    fn removed(&self) -> bool {
        self.watch.removed.load(Ordering::Acquire)
    }
    fn release(&mut self) -> Result<()> {
        if !self.pending.is_empty() {
            return Err(Error::State);
        }
        self.interfaces.clear();
        self.redirect.stop()
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        for p in &self.pending {
            let _ = p.io.cancel(&self.redirect);
        }
        while !self.pending.is_empty() {
            while self.completion().is_some() {}
            if !self.pending.is_empty() {
                std::thread::sleep(RETIRE_INTERVAL);
            }
        }
        self.watch.stop.store(true, Ordering::Release);
        self.watch.changed.signal();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scratch_admission_and_drop_return_all_credits_without_a_capture_driver() {
        let budget = Budget::new(ResourceLimits {
            bytes: NATIVE_REQUEST_BYTES + 8,
            requests: 1,
        });
        assert!(matches!(Io::new(&budget, 9, 0), Err(Error::Exhausted)));
        assert_eq!(budget.usage(), Usage::default());
        let io = Io::new(&budget, 8, 0).unwrap();
        assert!(io.terminal);
        assert_eq!(budget.usage().bytes, NATIVE_REQUEST_BYTES + 8);
        drop(io);
        assert_eq!(budget.usage(), Usage::default());
    }
    #[test]
    fn native_event_snapshot_retains_handles_until_the_waiter_releases_them() {
        let watch = Watch {
            changed: Handle::event().unwrap(),
            events: Mutex::new(Vec::new()),
            wake: Mutex::new(None),
            stop: AtomicBool::new(false),
            removed: AtomicBool::new(false),
        };
        let event = Arc::new(Event {
            handle: Handle::event().unwrap(),
            notified: AtomicBool::new(false),
        });
        let waiter = event.clone();
        watch.register(event.clone());
        watch.remove(&event);
        drop(event);
        waiter.handle.signal();
        // SAFETY: the waiter's Arc still owns the event after owner retirement.
        let status = unsafe { WaitForSingleObject(waiter.handle.0, 0) };
        assert_eq!(status, WAIT_OBJECT_0);
    }
}
