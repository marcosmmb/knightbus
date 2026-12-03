//! Serialized IOUSBHost controller bridge. No native pointer leaves this module.
#![allow(unsafe_code)]
use crate::{CAPABILITIES, MAX_TRANSFER, SLOTS};
use knightbus_core::{
    Budget, Completion, DescriptorSet, Error, ImporterBackend, MemoryReservation, Result,
    ThreadSignal,
    importer::{self, Driver, PendingRequest, Request, Signal, Snapshot},
    platform::ImporterProvider,
    topology::{self as usb, Topology},
};
use std::{ffi::c_void, ptr::NonNull, sync::Arc};

const ENDPOINTS: usize = usb::ENDPOINT_DIRECTION_SLOTS;
#[derive(Default)]
#[repr(C)]
struct NativeRequest {
    token: u64,
    length: u32,
    endpoint: u8,
    setup: [u8; usb::SETUP_SIZE],
}
unsafe extern "C" {
    fn kb_controller_bytes() -> usize;
    fn kb_controller_create(
        speed: u32,
        device: *const u8,
        device_length: usize,
        configuration: *const u8,
        configuration_length: usize,
        bos: *const u8,
        bos_length: usize,
    ) -> *mut c_void;
    fn kb_controller_notify(
        handle: *mut c_void,
        wake: extern "C" fn(*const c_void),
        context: *const c_void,
    );
    fn kb_controller_snapshot(handle: *mut c_void, tokens: *mut u64) -> bool;
    fn kb_controller_read(
        handle: *mut c_void,
        token: u64,
        request: *mut NativeRequest,
        payload: *mut u8,
        capacity: usize,
        consume: bool,
    ) -> bool;
    fn kb_controller_complete(
        handle: *mut c_void,
        token: u64,
        status: i32,
        payload: *const u8,
        length: usize,
    ) -> bool;
    fn kb_controller_destroy(handle: *mut c_void);
}
extern "C" fn wake(context: *const c_void) {
    // SAFETY: Controller retains this Arc until destroy has drained all callbacks.
    unsafe { &*context.cast::<ThreadSignal>() }.notify();
}
fn native_index(endpoint: u8) -> usize {
    usize::from(endpoint & usb::ENDPOINT_NUMBER_MASK)
        + if endpoint & usb::DIRECTION_IN != 0 {
            usb::IN_ENDPOINT_BIT_OFFSET as usize
        } else {
            0
        }
}
fn addresses(topology: &Topology) -> [Option<u8>; SLOTS] {
    std::array::from_fn(|slot| {
        if slot == 0 {
            Some(0)
        } else {
            topology
                .endpoints
                .iter()
                .flatten()
                .nth(slot - 1)
                .map(|ep| ep.address)
        }
    })
}
/// Provider selected by the platform crate and privileged broker.
pub struct Provider;
impl ImporterProvider for Provider {
    fn capabilities(&self) -> knightbus_core::Capabilities {
        CAPABILITIES
    }
    fn available(&self) -> Result<bool> {
        // IOUSBHost is part of supported macOS. Creation separately checks access.
        Ok(true)
    }
    fn create(
        &self,
        descriptors: DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        CAPABILITIES.descriptors(&descriptors)?;
        let native_budget = budget.clone();
        Ok(Box::new(importer::Backend::new(
            move || Controller::new(&native_budget),
            descriptors,
            budget,
        )?))
    }
    fn guidance(&self, _: Option<knightbus_core::host::DriverStatus>) -> &'static str {
        "macOS import requires the privileged KnightBus broker or Apple's com.apple.developer.usb.host-controller-interface entitlement. USB 1/2 control, bulk and interrupt devices are supported; isochronous and SuperSpeed devices are unsupported."
    }
}
/// Attachment-scoped virtual controller, owned exclusively by the native worker.
pub struct Controller {
    handle: Option<NonNull<c_void>>,
    tokens: [u64; ENDPOINTS],
    admitted: Option<(usize, u64)>,
    addresses: [Option<u8>; SLOTS],
    wake: Option<Arc<ThreadSignal>>,
    _memory: MemoryReservation,
}
// SAFETY: All controller access is serialized by its private dispatch queue. Rust
// has one owner; neither queue callbacks nor foreign callers access this struct.
unsafe impl Send for Controller {}
impl Controller {
    /// Reserve native storage before creating a controller or publishing USB ports.
    pub fn new(budget: &Budget) -> Result<Self> {
        // SAFETY: Pure size query; no handles or callbacks.
        let bytes = unsafe { kb_controller_bytes() };
        Ok(Self {
            handle: None,
            tokens: [0; ENDPOINTS],
            admitted: None,
            addresses: [None; SLOTS],
            wake: None,
            _memory: budget.reserve_memory(bytes)?,
        })
    }
    fn handle(&self) -> Result<*mut c_void> {
        self.handle.map(NonNull::as_ptr).ok_or(Error::State)
    }
    fn next(&self, mask: u32) -> Result<Option<(usize, NativeRequest)>> {
        for (slot, address) in self.addresses.iter().enumerate() {
            if mask & (1 << slot) == 0 {
                continue;
            }
            let Some(address) = address else {
                continue;
            };
            let token = self.tokens[native_index(*address)];
            if token == 0 {
                continue;
            }
            let mut request = NativeRequest::default();
            // SAFETY: Live owned handle and initialized output. Metadata read never touches payload.
            if unsafe {
                kb_controller_read(
                    self.handle()?,
                    token,
                    &mut request,
                    std::ptr::null_mut(),
                    0,
                    false,
                )
            } {
                if request.endpoint != *address || request.length as usize > MAX_TRANSFER {
                    return Err(Error::Invalid);
                }
                return Ok(Some((slot, request)));
            }
        }
        Ok(None)
    }
}
impl Driver for Controller {
    type Signal = ThreadSignal;
    const CAPABILITIES: knightbus_core::Capabilities = CAPABILITIES;
    const NATIVE_BYTES: usize = std::mem::size_of::<Self>();
    const SCRATCH_BYTES: usize = MAX_TRANSFER;
    fn attach(&mut self, descriptors: &DescriptorSet, _: &Budget) -> Result<()> {
        if self.handle.is_some() {
            return Err(Error::State);
        }
        CAPABILITIES.descriptors(descriptors)?;
        self.addresses = addresses(descriptors.topology());
        // SAFETY: Speed was validated above. Bridge returns a retained opaque owner.
        self.handle = NonNull::new(unsafe {
            kb_controller_create(
                descriptors.speed() as u32,
                descriptors.device().as_ptr(),
                descriptors.device().len(),
                descriptors.configuration().as_ptr(),
                descriptors.configuration().len(),
                descriptors.bos().as_ptr(),
                descriptors.bos().len(),
            )
        });
        self.handle.ok_or(Error::Denied).map(|_| ())
    }
    fn pending(&mut self, mask: u32, _: &Topology) -> Result<Option<PendingRequest>> {
        let next = self.next(mask)?;
        self.admitted = next.as_ref().map(|(slot, request)| (*slot, request.token));
        Ok(next.map(|(_, request)| PendingRequest {
            token: Some(request.token),
            bytes: request.length as usize,
            packets: 0,
        }))
    }
    fn fetch<'a>(
        &'a mut self,
        mask: u32,
        _: &Topology,
        scratch: &'a mut [u8],
    ) -> Result<Option<Request<'a>>> {
        let Some((slot, token)) = self.admitted.take() else {
            return Ok(None);
        };
        if mask & (1 << slot) == 0 {
            return Err(Error::State);
        }
        let mut request = NativeRequest {
            token,
            ..Default::default()
        };
        // SAFETY: The synchronous bridge copies at most scratch.len() bytes. A
        // canceled token yields no request, and never dereferences a stale pointer.
        if !unsafe {
            kb_controller_read(
                self.handle()?,
                request.token,
                &mut request,
                scratch.as_mut_ptr(),
                scratch.len(),
                true,
            )
        } {
            return Ok(None);
        }
        let input = if request.endpoint == 0 {
            request.setup[0]
        } else {
            request.endpoint
        } & usb::DIRECTION_IN
            != 0;
        let length = request.length as usize;
        if length > scratch.len() {
            return Err(Error::Invalid);
        }
        Ok(Some(Request {
            slot,
            token: request.token,
            endpoint: request.endpoint,
            length: request.length,
            setup: request.setup,
            payload: if input { &[] } else { &scratch[..length] },
            packets: &[],
            flags: 0,
            start_frame: 0,
        }))
    }
    fn complete(&mut self, token: u64, completion: &Completion, _: &mut [u8]) -> Result<()> {
        let length = completion.actual_length as usize;
        let bytes = completion.transfer.buffer();
        if length > bytes.len() {
            return Err(Error::Invalid);
        }
        // SAFETY: Synchronous copy from the live transfer; bridge validates token
        // and native buffer bounds before touching mapped memory.
        if unsafe {
            kb_controller_complete(
                self.handle()?,
                token,
                completion.status,
                bytes.as_ptr(),
                length,
            )
        } {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }
    fn snapshot(&mut self) -> Result<Snapshot> {
        // SAFETY: Bridge writes exactly ENDPOINTS entries to this fixed array.
        if !unsafe { kb_controller_snapshot(self.handle()?, self.tokens.as_mut_ptr()) } {
            return Err(Error::Unavailable);
        }
        let tokens = std::array::from_fn(|slot| {
            self.addresses[slot].map_or(0, |address| self.tokens[native_index(address)])
        });
        let live = tokens.iter().enumerate().fold(0, |mask, (slot, token)| {
            mask | if *token != 0 { 1 << slot } else { 0 }
        });
        Ok(Snapshot { live, tokens })
    }
    fn notifications(&mut self, signal: Arc<Self::Signal>) -> Result<()> {
        let handle = self.handle()?;
        let previous = self.wake.replace(signal);
        // SAFETY: Arc allocation stays live until native destroy drains callbacks.
        unsafe {
            kb_controller_notify(
                handle,
                wake,
                Arc::as_ptr(self.wake.as_ref().unwrap()).cast(),
            )
        };
        drop(previous);
        Ok(())
    }
    fn detach(&mut self) -> Result<()> {
        if let Some(handle) = self.handle.take() {
            // SAFETY: Unique retained owner; destroy stops callbacks, destroys the
            // user client and drains the serial queue before releasing storage.
            unsafe { kb_controller_destroy(handle.as_ptr()) };
        }
        self.wake = None;
        self.tokens.fill(0);
        self.admitted = None;
        Ok(())
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use knightbus_core::ResourceLimits;
    #[test]
    fn native_storage_is_admitted_before_controller_creation() {
        let small = Budget::new(ResourceLimits {
            bytes: 1,
            requests: 1,
        });
        assert!(matches!(Controller::new(&small), Err(Error::Exhausted)));
        assert_eq!(small.usage().bytes, 0);
        let budget = Budget::new(ResourceLimits {
            bytes: MAX_TRANSFER,
            requests: SLOTS,
        });
        let controller = Controller::new(&budget).unwrap();
        assert!(controller.handle.is_none());
        assert!(budget.usage().bytes > 0);
        drop(controller);
        assert_eq!(budget.usage().bytes, 0);
    }
    #[test]
    fn unsupported_iso_descriptors_never_allocate_a_native_controller() {
        let budget = Budget::new(ResourceLimits {
            bytes: MAX_TRANSFER,
            requests: SLOTS,
        });
        let device = [18, 1, 0, 2, 0, 0, 0, 64, 9, 18, 1, 75, 0, 1, 0, 0, 0, 1];
        let configuration = [
            9, 2, 25, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 0xff, 0, 0, 0, 7, 5, 0x81, 1, 64, 0, 1,
        ];
        let descriptors =
            DescriptorSet::new(&budget, &device, &configuration, &[], usb::Speed::Full).unwrap();
        assert!(matches!(
            Provider.create(descriptors, budget.clone()),
            Err(Error::Unsupported)
        ));
        assert_eq!(budget.usage().bytes, 0);
    }
    #[test]
    fn endpoint_directions_do_not_alias() {
        assert_eq!(native_index(0), 0);
        for endpoint in 1..=usb::ENDPOINT_NUMBER_MASK {
            assert_ne!(
                native_index(endpoint),
                native_index(endpoint | usb::DIRECTION_IN)
            );
            assert!(native_index(endpoint | usb::DIRECTION_IN) < ENDPOINTS);
        }
    }
}
