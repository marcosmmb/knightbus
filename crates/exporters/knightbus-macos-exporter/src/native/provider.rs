//! Native setup implementation; no transport or service policy lives here.
use crate::native;
use knightbus_core::{platform::*, *};

/// Native physical-device provider.
pub struct Provider;
impl ExporterProvider for Provider {
    fn list(&self, inventory: Inventory) -> Result<Vec<PhysicalDevice>> {
        Ok(native::enumerate()?
            .into_iter()
            .filter(|id| matches!(inventory, Inventory::All) || native::share_candidate(*id))
            .map(|id| PhysicalDevice {
                id: id.device_key().id,
                registry: id.registry_id,
                vendor: id.vendor,
                product: id.product,
                name: native::display_name(id),
            })
            .collect())
    }
    fn inspect(&self, registry: u64) -> Result<Device> {
        let id = native::enumerate()?
            .into_iter()
            .find(|id| id.registry_id == registry)
            .ok_or(Error::NotFound)?;
        let key = id.device_key();
        Ok(native::inspect(id, key)?.device)
    }
    fn storage_plan(&self, registry: u64) -> Result<StoragePlan> {
        super::storage::plan(registry)
    }
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport> {
        if capture.generation == 0 {
            return Err(Error::Invalid);
        }
        let id = native::enumerate()?
            .into_iter()
            .find(|id| id.registry_id == capture.registry)
            .ok_or(Error::NotFound)?;
        if capture.storage_unmounted {
            native::request_storage_access(capture.registry)?;
        }
        let name = native::display_name(id);
        let key = DeviceKey {
            id: id.device_key().id,
            generation: capture.generation,
        };
        let snapshot = native::inspect(id, key)?;
        capture.validate(&snapshot.device)?;
        let device = snapshot.device.clone();
        let native_budget = budget.clone();
        let backend = exporter::Backend::new(device.clone(), budget, move || {
            crate::native::Native::open(snapshot, true, native_budget)
        })?;
        Ok(PreparedExport {
            device,
            name,
            backend: Box::new(backend),
        })
    }
    fn guidance(&self, privileged_capture: bool) -> &'static str {
        if privileged_capture {
            "Administrator capture is available. Only an authorized device attachment takes control from OS drivers; replug or release requires a fresh selection."
        } else {
            "Approve administrator setup when sharing a device to enable USB capture. Pairing and inspection do not need capture access."
        }
    }
}
