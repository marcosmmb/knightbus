//! Platform setup contracts. Native handles and OS identities stay in providers.
use crate::{
    Budget, Capabilities, DescriptorSet, Device, DeviceId, Error, ExporterBackend, ImporterBackend,
    Result,
};

/// Read-only metadata; reading a name must not claim a physical interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalDevice {
    /// Stable device identity used by the exporter inventory.
    pub id: DeviceId,
    /// Opaque physical incarnation selected by the OS.
    pub registry: u64,
    /// Vendor metadata, never authorization.
    pub vendor: u16,
    /// Product metadata, never authorization.
    pub product: u16,
    /// Optional OS-cached product name.
    pub name: Option<String>,
}

/// Inventory selection, independent of native capture permissions.
#[derive(Clone, Copy)]
pub enum Inventory {
    /// All physical devices available to the inspector.
    All,
    /// Devices suitable for sharing, excluding infrastructure such as hubs.
    Shareable,
}

/// Explicit capture consent and an independently allocated session generation.
#[derive(Clone, Copy)]
pub struct Capture {
    /// Opaque physical incarnation returned by discovery.
    pub registry: u64,
    /// Fresh capture generation, including repeated selection without replugging.
    pub generation: u64,
    /// Caller confirmed storage unmounting; native safety checks still apply.
    pub storage_unmounted: bool,
}
impl Capture {
    /// Reject storage without explicit consent before constructing a backend.
    pub fn validate(&self, device: &Device) -> Result<()> {
        if self.generation == 0 {
            return Err(Error::Invalid);
        }
        if device.is_storage() && !self.storage_unmounted {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

impl Device {
    /// Storage consent applies to the device class and every configuration,
    /// including inactive interfaces on composite USB devices.
    pub fn is_storage(&self) -> bool {
        self.wire.class == crate::topology::CLASS_MASS_STORAGE
            || self
                .configurations
                .iter()
                .flat_map(|c| &c.interfaces)
                .any(|i| i.class.class == crate::topology::CLASS_MASS_STORAGE)
    }
}

/// A single approval cannot cover multiple disks behind one USB bridge.
pub fn single_disk<T>(disks: impl IntoIterator<Item = T>) -> Result<T> {
    let mut disks = disks.into_iter();
    let disk = disks.next().ok_or(Error::NotFound)?;
    if disks.next().is_some() {
        return Err(Error::Unsupported);
    }
    Ok(disk)
}

type PrepareStorage = dyn FnOnce(&dyn Fn() -> bool) -> Result<()> + Send + Sync;

/// One use of a native media snapshot. No file handles or mount changes are
/// needed to keep a plan while the application authenticates the remote peer.
pub struct StoragePlan(Box<PrepareStorage>);
impl StoragePlan {
    /// Bind the provider's stable media identity and layout to this approval.
    /// Access checks and any clean unmount run only after the exchange.
    pub fn new<T: Eq + Send + Sync + 'static>(
        expected: T,
        inspect: impl Fn() -> Result<T> + Send + Sync + 'static,
        prepare: impl FnOnce(&T, &dyn Fn() -> bool) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Box::new(move |cancelled| {
            let recheck = || {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                if inspect()? != expected {
                    return Err(Error::State);
                }
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                Ok(())
            };
            recheck()?;
            prepare(&expected, cancelled)?;
            recheck()
        }))
    }

    /// Consume the approval even on failure. Native attachment must still
    /// exclude local mounts when it takes control of the USB interfaces.
    pub fn apply(self, cancelled: &dyn Fn() -> bool) -> Result<()> {
        (self.0)(cancelled)
    }
}

/// Validated inventory and a lazy backend; physical claiming happens on import.
pub struct PreparedExport {
    /// Validated descriptors with the requested capture generation.
    pub device: Device,
    /// Optional display name from the same physical selection.
    pub name: Option<String>,
    /// Native worker, or a broker proxy with the same retirement contract.
    pub backend: Box<dyn ExporterBackend + Send>,
}

/// Platform-owned discovery, inspection and authorized capture preparation.
pub trait ExporterProvider: Sync {
    /// Enumerate cached metadata without capturing devices.
    fn list(&self, inventory: Inventory) -> Result<Vec<PhysicalDevice>>;
    /// Inspect the selected incarnation without capturing interfaces.
    fn inspect(&self, registry: u64) -> Result<Device>;
    /// Inspect storage without claiming or unmounting it. Providers must
    /// verify a single physical disk and guard it again at native capture.
    fn storage_plan(&self, _registry: u64) -> Result<StoragePlan> {
        Err(Error::Unsupported)
    }
    /// Prepare a lazy worker after caller authorization; enforce native consent.
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport>;
    /// User-facing setup requirements for this backend.
    fn guidance(&self, privileged_capture: bool) -> &'static str;
}

/// Platform-owned virtual-controller construction, independent of transport.
pub trait ImporterProvider: Sync {
    /// Limits enforced before descriptors or native workers are admitted.
    fn capabilities(&self) -> Capabilities;
    /// Read-only installation probe; attachment still checks actual access.
    fn available(&self) -> Result<bool>;
    /// Create a lazy native worker using validated descriptors and its budget.
    fn create(
        &self,
        descriptors: DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>>;
    /// User-facing setup requirements for this backend.
    fn guidance(&self, status: Option<crate::host::DriverStatus>) -> &'static str;
}
