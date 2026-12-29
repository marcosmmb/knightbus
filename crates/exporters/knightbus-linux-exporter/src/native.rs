//! Asynchronous libusb ownership. Each buffer survives until its terminal callback.
mod provider;
mod storage;
use crate::{
    CAPABILITIES, SLOTS,
    inventory::{Snapshot, io_error},
};
use knightbus_core::{
    Budget, Buffer, Completion, Configuration, Endpoint, Error, Interface, MemoryReservation,
    Result, Transfer, TransferId, TransferKind,
    exporter::{ControlError, Driver, InterfaceDriver, SubmitError},
    usbip::{self, status},
};
use knightbus_usb as usb;
use libusb1_sys::{self as ffi, constants::*};
pub use provider::Provider;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    ptr::NonNull,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::Waker,
    thread::JoinHandle,
    time::Duration,
};

// Idle removal detection and reactor shutdown are bounded independently of USB I/O.
const EVENT_INTERVAL: Duration = Duration::from_millis(100);
const RETIRE_INTERVAL: Duration = Duration::from_millis(1);
// libusb's opaque per-transfer OS allocation, in addition to its public structure.
const NATIVE_TRANSFER_OVERHEAD: usize = 4096;
const NATIVE_DEVICE_OVERHEAD: usize = 64 * 1024;
const CONTROL_TIMEOUT_MS: u32 = 5_000;
const UNCONFIGURED: i32 = -1;

fn error(code: i32) -> Error {
    match code {
        LIBUSB_ERROR_ACCESS => Error::Denied,
        LIBUSB_ERROR_NO_DEVICE | LIBUSB_ERROR_NOT_FOUND => Error::NotFound,
        LIBUSB_ERROR_BUSY => Error::Exhausted,
        LIBUSB_ERROR_NO_MEM => Error::Exhausted,
        LIBUSB_ERROR_INVALID_PARAM => Error::Invalid,
        LIBUSB_ERROR_NOT_SUPPORTED => Error::Unsupported,
        LIBUSB_ERROR_TIMEOUT => Error::Deadline,
        _ => Error::Unavailable,
    }
}
fn check(code: i32) -> Result<()> {
    if code == LIBUSB_SUCCESS {
        Ok(())
    } else {
        Err(error(code))
    }
}
fn control_error(code: i32) -> ControlError {
    if code == LIBUSB_ERROR_PIPE {
        status::PIPE.into()
    } else {
        error(code).into()
    }
}
fn completion_status(code: i32) -> i32 {
    match code {
        LIBUSB_TRANSFER_COMPLETED => status::SUCCESS,
        LIBUSB_TRANSFER_TIMED_OUT => status::TIMED_OUT,
        LIBUSB_TRANSFER_CANCELLED => status::CANCELLED,
        LIBUSB_TRANSFER_STALL => status::PIPE,
        LIBUSB_TRANSFER_NO_DEVICE => status::NO_DEVICE,
        LIBUSB_TRANSFER_OVERFLOW => status::OVERFLOW,
        _ => status::IO,
    }
}

struct Context(NonNull<ffi::libusb_context>);
// SAFETY: libusb contexts support concurrent API calls and a dedicated event thread.
unsafe impl Send for Context {}
// SAFETY: event handling and device I/O use libusb's internal synchronization.
unsafe impl Sync for Context {}
impl Context {
    fn new() -> Result<Self> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: raw is a valid output pointer and this call creates an owned context.
        check(unsafe { ffi::libusb_init(&mut raw) })?;
        Ok(Self(NonNull::new(raw).ok_or(Error::Unavailable)?))
    }
    fn events(&self) -> i32 {
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: EVENT_INTERVAL.as_micros() as _,
        };
        // SAFETY: the Arc keeps the context alive for the entire event call.
        unsafe { ffi::libusb_handle_events_timeout(self.0.as_ptr(), &timeout) }
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the last Arc drops only after handles and the event thread retire.
        unsafe { ffi::libusb_exit(self.0.as_ptr()) };
    }
}
#[derive(Default)]
struct Reactor {
    stop: AtomicBool,
    removed: AtomicBool,
    wake: Mutex<Option<Waker>>,
}
impl Reactor {
    fn notify(&self) {
        if let Ok(wake) = self.wake.lock()
            && let Some(wake) = &*wake
        {
            wake.wake_by_ref();
        }
    }
}
struct Callback {
    done: AtomicBool,
    reactor: Arc<Reactor>,
}
extern "system" fn completed(raw: *mut ffi::libusb_transfer) {
    // SAFETY: Storage retains both the transfer and boxed callback until done.
    // Clone everything needed before publishing retirement; no raw access follows it.
    let callback = unsafe { &*((*raw).user_data.cast::<Callback>()) };
    let reactor = callback.reactor.clone();
    callback.done.store(true, Ordering::Release);
    reactor.notify();
}
struct Storage {
    raw: NonNull<ffi::libusb_transfer>,
    callback: Box<Callback>,
    buffer: Buffer,
    _credit: MemoryReservation,
}
impl Drop for Storage {
    fn drop(&mut self) {
        // SAFETY: the owner only drops after callback retirement or submission failure.
        unsafe { ffi::libusb_free_transfer(self.raw.as_ptr()) };
    }
}
struct Pending {
    id: TransferId,
    transfer: Transfer,
    storage: Storage,
}

/// One claimed interface; topology changes affect only its own endpoints.
pub struct NativeInterface {
    handle: NonNull<ffi::libusb_device_handle>,
    setting: Interface,
}
impl InterfaceDriver for NativeInterface {
    fn select_alternate(&mut self, setting: &Interface) -> std::result::Result<(), ControlError> {
        // SAFETY: the parent owns this live handle; the core drained this interface.
        let code = unsafe {
            ffi::libusb_set_interface_alt_setting(
                self.handle.as_ptr(),
                i32::from(setting.number),
                i32::from(setting.alternate),
            )
        };
        if code != LIBUSB_SUCCESS {
            return Err(control_error(code));
        }
        self.setting = setting.clone();
        Ok(())
    }
    fn clear_halt(&mut self, address: u8) -> std::result::Result<(), ControlError> {
        // SAFETY: the parent owns the handle and the core drained the addressed pipe.
        let code = unsafe { ffi::libusb_clear_halt(self.handle.as_ptr(), address) };
        if code == LIBUSB_SUCCESS {
            Ok(())
        } else {
            Err(control_error(code))
        }
    }
}

/// Physical device owner. Constructed on the engine worker after authorization.
pub struct Native {
    context: Arc<Context>,
    handle: NonNull<ffi::libusb_device_handle>,
    // wrap_sys_device borrows this descriptor; close it only after libusb_close.
    _file: File,
    snapshot: Snapshot,
    budget: Budget,
    interfaces: BTreeMap<u8, NativeInterface>,
    detached: BTreeSet<u8>,
    configuration: u8,
    pending: Vec<Pending>,
    reactor: Arc<Reactor>,
    worker: Option<JoinHandle<()>>,
    released: bool,
    _credit: MemoryReservation,
}
impl Native {
    /// Claim this exact incarnation. Storage requires explicit unmounted consent.
    pub fn open(
        snapshot: Snapshot,
        capture: bool,
        storage_unmounted: bool,
        budget: Budget,
    ) -> Result<Self> {
        if !capture || (snapshot.device.is_storage() && !storage_unmounted) {
            return Err(Error::Denied);
        }
        let disk = snapshot
            .device
            .is_storage()
            .then(|| storage::inspect(&snapshot.identity))
            .transpose()?;
        Self::open_checked(snapshot, disk, budget)
    }

    fn open_checked(
        snapshot: Snapshot,
        disk: Option<storage::Disk>,
        budget: Budget,
    ) -> Result<Self> {
        if snapshot.device.is_storage() != disk.is_some() {
            return Err(Error::Denied);
        }
        if !snapshot.identity.present() {
            return Err(Error::NotFound);
        }
        let credit =
            budget.reserve_memory(NATIVE_DEVICE_OVERHEAD + snapshot.device.storage_bytes()?)?;
        let file = File::options()
            .read(true)
            .write(true)
            .open(snapshot.identity.usbfs())
            .map_err(io_error)?;
        if file.metadata().map_err(io_error)?.ino() != snapshot.usbfs_inode
            || !snapshot.identity.present()
        {
            return Err(Error::NotFound);
        }
        let context = Arc::new(Context::new()?);
        let mut raw = std::ptr::null_mut();
        // SAFETY: the owned file and context outlive this borrowed libusb handle.
        check(unsafe {
            ffi::libusb_wrap_sys_device(context.0.as_ptr(), file.as_raw_fd() as _, &mut raw)
        })?;
        let handle = NonNull::new(raw).ok_or(Error::Unavailable)?;
        let mut owner = Self {
            context,
            handle,
            _file: file,
            snapshot,
            budget,
            interfaces: BTreeMap::new(),
            detached: BTreeSet::new(),
            configuration: 0,
            pending: Vec::with_capacity(SLOTS),
            reactor: Arc::new(Reactor::default()),
            worker: None,
            released: false,
            _credit: credit,
        };
        let mut current = 0;
        // SAFETY: the device handle is live and current is valid output storage.
        check(unsafe { ffi::libusb_get_configuration(owner.handle.as_ptr(), &mut current) })?;
        if current != i32::from(owner.snapshot.device.wire.configuration) {
            return Err(Error::State);
        }
        let configuration = owner
            .snapshot
            .device
            .configurations
            .iter()
            .find(|c| i32::from(c.value) == current)
            .ok_or(Error::Invalid)?
            .clone();
        owner.configuration = configuration.value;
        let _claim = disk
            .map(|disk| disk.claim(&owner.snapshot.identity))
            .transpose()?;
        owner.claim(&configuration)?;
        let context = owner.context.clone();
        let reactor = owner.reactor.clone();
        let identity = owner.snapshot.identity.clone();
        owner.worker = Some(
            std::thread::Builder::new()
                .name("linux-usb-events".into())
                .spawn(move || {
                    while !reactor.stop.load(Ordering::Acquire) {
                        let code = context.events();
                        if !identity.present()
                            || !matches!(code, LIBUSB_SUCCESS | LIBUSB_ERROR_INTERRUPTED)
                        {
                            reactor.removed.store(true, Ordering::Release);
                            reactor.notify();
                        }
                    }
                })
                .map_err(|_| Error::Unavailable)?,
        );
        Ok(owner)
    }
    fn claim(&mut self, configuration: &Configuration) -> Result<()> {
        for setting in configuration.interfaces.iter().filter(|i| i.alternate == 0) {
            // SAFETY: all management operations use the owned live device handle.
            let active = unsafe {
                ffi::libusb_kernel_driver_active(self.handle.as_ptr(), i32::from(setting.number))
            };
            if active < 0 {
                return Err(error(active));
            }
            if active != 0 {
                // SAFETY: explicit capture consent authorizes detaching this interface.
                check(unsafe {
                    ffi::libusb_detach_kernel_driver(
                        self.handle.as_ptr(),
                        i32::from(setting.number),
                    )
                })?;
                self.detached.insert(setting.number);
            }
            // SAFETY: this owner holds the device throughout the interface claim.
            check(unsafe {
                ffi::libusb_claim_interface(self.handle.as_ptr(), i32::from(setting.number))
            })?;
            self.interfaces.insert(
                setting.number,
                NativeInterface {
                    handle: self.handle,
                    setting: setting.clone(),
                },
            );
            // Establish the advertised alternate zero even if a previous owner changed it.
            self.interfaces
                .get_mut(&setting.number)
                .ok_or(Error::Internal)?
                .select_alternate(setting)
                .map_err(|_| Error::Unavailable)?;
        }
        Ok(())
    }
    fn unclaim(&mut self) -> Result<()> {
        let numbers: Vec<_> = self.interfaces.keys().copied().collect();
        for number in numbers {
            // SAFETY: only called after all interface transfers have retired.
            let code =
                unsafe { ffi::libusb_release_interface(self.handle.as_ptr(), i32::from(number)) };
            if !matches!(
                code,
                LIBUSB_SUCCESS | LIBUSB_ERROR_NO_DEVICE | LIBUSB_ERROR_NOT_FOUND
            ) {
                return Err(error(code));
            }
            self.interfaces.remove(&number);
        }
        Ok(())
    }
    fn storage(&self, transfer: &Transfer) -> Result<Storage> {
        let control = transfer.header().endpoint == 0;
        let count = transfer.layout().len();
        if count > 0
            && (transfer.header().transfer_flags & usbip::ISO_ASAP == 0
                || transfer.header().start_frame != 0)
        {
            return Err(Error::Unsupported);
        }
        let bytes = transfer.buffer().len() + if control { usb::SETUP_SIZE } else { 0 };
        let credit = self.budget.reserve_memory(
            NATIVE_TRANSFER_OVERHEAD
                + std::mem::size_of::<ffi::libusb_transfer>()
                + count * std::mem::size_of::<ffi::libusb_iso_packet_descriptor>()
                + std::mem::size_of::<Callback>(),
        )?;
        let mut buffer = self.budget.buffer(bytes)?;
        if control {
            buffer.as_mut_slice()[..usb::SETUP_SIZE].copy_from_slice(&transfer.header().setup);
        }
        if transfer.header().direction == usbip::Direction::Out {
            if count == 0 {
                let offset = if control { usb::SETUP_SIZE } else { 0 };
                buffer.as_mut_slice()[offset..].copy_from_slice(transfer.buffer());
            } else {
                let mut offset = 0;
                for p in transfer.layout() {
                    let length = p.length as usize;
                    buffer.as_mut_slice()[offset..offset + length].copy_from_slice(
                        &transfer.buffer()[p.offset as usize..p.offset as usize + length],
                    );
                    offset += length;
                }
            }
        }
        // SAFETY: count is bounded by the validated capabilities and fits c_int.
        let raw = NonNull::new(unsafe { ffi::libusb_alloc_transfer(count as i32) })
            .ok_or(Error::Exhausted)?;
        let callback = Box::new(Callback {
            done: AtomicBool::new(false),
            reactor: self.reactor.clone(),
        });
        let mut storage = Storage {
            raw,
            callback,
            buffer,
            _credit: credit,
        };
        let endpoint = transfer.header().endpoint as u8
            | if transfer.header().direction == usbip::Direction::In {
                usb::DIRECTION_IN
            } else {
                0
            };
        let kind = if control {
            LIBUSB_TRANSFER_TYPE_CONTROL
        } else {
            match self.endpoint(endpoint).ok_or(Error::Invalid)?.kind {
                TransferKind::Control => return Err(Error::Invalid),
                TransferKind::Bulk => LIBUSB_TRANSFER_TYPE_BULK,
                TransferKind::Interrupt => LIBUSB_TRANSFER_TYPE_INTERRUPT,
                TransferKind::Isochronous => LIBUSB_TRANSFER_TYPE_ISOCHRONOUS,
            }
        };
        // SAFETY: the unsubmitted transfer is exclusively owned. Its callback and
        // payload are stable heap allocations retained in Storage through retirement.
        unsafe {
            let raw = storage.raw.as_mut();
            raw.dev_handle = self.handle.as_ptr();
            raw.endpoint = endpoint;
            raw.transfer_type = kind;
            raw.timeout = if control { CONTROL_TIMEOUT_MS } else { 0 };
            raw.buffer = storage.buffer.as_mut_slice().as_mut_ptr();
            raw.length = bytes as i32;
            raw.callback = completed;
            raw.user_data = (&mut *storage.callback as *mut Callback).cast();
            raw.num_iso_packets = count as i32;
            if count > 0 {
                let packets =
                    std::slice::from_raw_parts_mut(raw.iso_packet_desc.as_mut_ptr(), count);
                let mut packed_length = 0;
                for (native, packet) in packets.iter_mut().zip(transfer.layout()) {
                    native.length = packet.length;
                    packed_length += packet.length;
                }
                raw.length = packed_length as i32;
            }
        }
        Ok(storage)
    }
}
impl Driver for Native {
    type Interface = NativeInterface;
    const CAPABILITIES: knightbus_core::Capabilities = CAPABILITIES;
    fn configuration(&self) -> u8 {
        self.configuration
    }
    fn interface(&mut self, number: u8) -> Result<&mut NativeInterface> {
        self.interfaces.get_mut(&number).ok_or(Error::NotFound)
    }
    fn configure(
        &mut self,
        configuration: Option<&Configuration>,
    ) -> std::result::Result<(), ControlError> {
        self.unclaim()?;
        let value = configuration.map_or(UNCONFIGURED, |c| i32::from(c.value));
        // SAFETY: the shared worker drained all transfers and released interfaces.
        let code = unsafe { ffi::libusb_set_configuration(self.handle.as_ptr(), value) };
        if code != LIBUSB_SUCCESS {
            return Err(control_error(code));
        }
        self.configuration = 0;
        if let Some(configuration) = configuration {
            self.claim(configuration)?;
            self.configuration = configuration.value;
        }
        Ok(())
    }
    fn set_waker(&mut self, waker: Waker) {
        if let Ok(mut wake) = self.reactor.wake.lock() {
            *wake = Some(waker);
        }
        self.reactor.notify();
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
        if self.pending.len() == SLOTS {
            return Err((SubmitError::Busy, transfer));
        }
        let storage = match self.storage(&transfer) {
            Ok(storage) => storage,
            Err(error) => return Err((SubmitError::Failed(error), transfer)),
        };
        // SAFETY: Storage owns every referenced allocation until the callback.
        let code = unsafe { ffi::libusb_submit_transfer(storage.raw.as_ptr()) };
        if code != LIBUSB_SUCCESS {
            return Err((SubmitError::Failed(error(code)), transfer));
        }
        self.pending.push(Pending {
            id,
            transfer,
            storage,
        });
        Ok(())
    }
    fn cancel(&mut self, id: TransferId) -> Result<()> {
        if let Some(p) = self.pending.iter().find(|p| p.id == id)
            && !p.storage.callback.done.load(Ordering::Acquire)
        {
            // SAFETY: the pending owner and payload remain alive through callback retirement.
            let code = unsafe { ffi::libusb_cancel_transfer(p.storage.raw.as_ptr()) };
            if !matches!(code, LIBUSB_SUCCESS | LIBUSB_ERROR_NOT_FOUND) {
                return Err(error(code));
            }
        }
        Ok(())
    }
    fn completion(&mut self) -> Option<(TransferId, Completion)> {
        let index = self
            .pending
            .iter()
            .position(|p| p.storage.callback.done.load(Ordering::Acquire))?;
        let Pending {
            id,
            mut transfer,
            storage,
        } = self.pending.swap_remove(index);
        // SAFETY: acquiring done observes all libusb result writes; native access is retired.
        let raw = unsafe { storage.raw.as_ref() };
        let mut status = completion_status(raw.status);
        let mut actual_length = raw.actual_length.max(0) as u32;
        if transfer.layout().is_empty() {
            let offset = if transfer.header().endpoint == 0 {
                usb::SETUP_SIZE
            } else {
                0
            };
            if actual_length as usize > transfer.buffer().len() {
                status = status::OVERFLOW;
                actual_length = 0;
            }
            if transfer.header().direction == usbip::Direction::In {
                transfer.buffer_mut()[..actual_length as usize].copy_from_slice(
                    &storage.buffer.as_slice()[offset..offset + actual_length as usize],
                );
            }
        } else {
            // SAFETY: the flexible array has the exact count allocated at submission.
            let packets = unsafe {
                std::slice::from_raw_parts(raw.iso_packet_desc.as_ptr(), transfer.layout().len())
            };
            actual_length = 0;
            let mut packed_offset = 0;
            for (index, p) in packets.iter().enumerate() {
                let layout = transfer.layout()[index].clone();
                let valid = p.actual_length <= layout.length;
                let length = if valid { p.actual_length } else { 0 };
                if transfer.header().direction == usbip::Direction::In {
                    transfer.buffer_mut()
                        [layout.offset as usize..(layout.offset + length) as usize]
                        .copy_from_slice(
                            &storage.buffer.as_slice()
                                [packed_offset..packed_offset + length as usize],
                        );
                }
                let packet = &mut transfer.packets_mut()[index];
                packet.actual_length = length;
                packet.status = if valid {
                    completion_status(p.status)
                } else {
                    status::OVERFLOW
                };
                actual_length += length;
                packed_offset += layout.length as usize;
            }
        }
        if status == status::NO_DEVICE {
            self.reactor.removed.store(true, Ordering::Release);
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
        self.reactor.removed.load(Ordering::Acquire)
    }
    fn release(&mut self) -> Result<()> {
        if !self.pending.is_empty() {
            return Err(Error::State);
        }
        self.unclaim()?;
        let original = self.snapshot.device.wire.configuration;
        if self.configuration != original && self.snapshot.identity.present() {
            // SAFETY: every transfer and interface has retired. Restore the
            // inspected configuration before returning ownership to its drivers.
            check(unsafe {
                ffi::libusb_set_configuration(self.handle.as_ptr(), i32::from(original))
            })?;
            self.configuration = original;
        }
        let numbers: Vec<_> = self.detached.iter().copied().collect();
        for number in numbers {
            // SAFETY: only drivers detached by this owner are reattached after drain.
            let code = unsafe {
                ffi::libusb_attach_kernel_driver(self.handle.as_ptr(), i32::from(number))
            };
            if !matches!(
                code,
                LIBUSB_SUCCESS
                    | LIBUSB_ERROR_NO_DEVICE
                    | LIBUSB_ERROR_NOT_FOUND
                    | LIBUSB_ERROR_BUSY
            ) {
                return Err(error(code));
            }
            self.detached.remove(&number);
        }
        self.released = true;
        Ok(())
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        // Exceptional destruction still retains every callback owner. The event
        // thread remains running until cancellation has actually completed.
        for p in &self.pending {
            // SAFETY: pending storage remains alive until the retirement loop below.
            unsafe { ffi::libusb_cancel_transfer(p.storage.raw.as_ptr()) };
        }
        while !self.pending.is_empty() {
            while self.completion().is_some() {}
            if !self.pending.is_empty() {
                std::thread::sleep(RETIRE_INTERVAL);
            }
        }
        if !self.released {
            let _ = self.release();
        }
        self.reactor.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // SAFETY: callbacks, interfaces and the event thread retired; the borrowed
        // USB file remains open until after this destructor returns.
        unsafe { ffi::libusb_close(self.handle.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_statuses_preserve_stall_cancellation_and_removal() {
        assert_eq!(completion_status(LIBUSB_TRANSFER_STALL), status::PIPE);
        assert_eq!(
            completion_status(LIBUSB_TRANSFER_CANCELLED),
            status::CANCELLED
        );
        assert_eq!(
            completion_status(LIBUSB_TRANSFER_NO_DEVICE),
            status::NO_DEVICE
        );
        assert_eq!(
            completion_status(LIBUSB_TRANSFER_OVERFLOW),
            status::OVERFLOW
        );
        assert_eq!(completion_status(LIBUSB_TRANSFER_COMPLETED), 0);
    }
}
