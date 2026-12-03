//! Native setup implementation; no transport or service policy lives here.
use crate::inventory;
use knightbus_core::{platform::*, *};

/// Native physical-device provider.
pub struct Provider;
impl ExporterProvider for Provider {
    fn list(&self, inventory: Inventory) -> Result<Vec<PhysicalDevice>> {
        Ok(inventory::enumerate()?
            .into_iter()
            .filter(|id| {
                matches!(inventory, Inventory::All)
                    || knightbus_core::topology::shareable_class(id.class)
            })
            .map(|id| PhysicalDevice {
                id: id.device_key().id,
                registry: id.registry_id,
                vendor: id.vendor,
                product: id.product,
                name: id.name.clone(),
            })
            .collect())
    }
    fn inspect(&self, registry: u64) -> Result<Device> {
        let id = inventory::enumerate()?
            .into_iter()
            .find(|id| id.registry_id == registry)
            .ok_or(Error::NotFound)?;
        let key = id.device_key();
        Ok(inventory::inspect(id, key)?.device)
    }
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport> {
        if capture.generation == 0 {
            return Err(Error::Invalid);
        }
        let id = inventory::enumerate()?
            .into_iter()
            .find(|id| id.registry_id == capture.registry)
            .ok_or(Error::NotFound)?;

        let name = id.name.clone();
        let key = DeviceKey {
            id: id.device_key().id,
            generation: capture.generation,
        };
        let snapshot = inventory::inspect(id, key)?;
        capture.validate(&snapshot.device)?;
        let device = snapshot.device.clone();
        let native_budget = budget.clone();
        let backend = exporter::Backend::new(device.clone(), budget, move || {
            crate::native::Native::open(snapshot, true, capture.storage_unmounted, native_budget)
        })?;
        Ok(PreparedExport {
            device,
            name,
            backend: Box::new(backend),
        })
    }
    fn guidance(&self, privileged_capture: bool) -> &'static str {
        let _ = privileged_capture;
        "Linux export requires write access to the selected /dev/bus/usb device and consent to detach its interface drivers. Unmount storage first."
    }
}
