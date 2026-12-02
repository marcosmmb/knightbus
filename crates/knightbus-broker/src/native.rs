use knightbus_core::*;
pub(crate) struct Native;
impl super::server::Factory for Native {
    fn inspect(&mut self, registry: u64) -> Result<Device> {
        #[cfg(target_os = "macos")]
        {
            use knightbus_macos_exporter::native;
            let id = native::enumerate()?
                .into_iter()
                .find(|id| id.registry_id == registry)
                .ok_or(Error::NotFound)?;
            Ok(native::inspect(id, id.device_key())?.device)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = registry;
            Err(Error::Unsupported)
        }
    }
    fn exporter(
        &mut self,
        registry: u64,
        storage: bool,
        generation: u64,
        budget: &Budget,
    ) -> Result<(Device, Box<dyn ExporterBackend + Send>)> {
        #[cfg(target_os = "macos")]
        {
            use knightbus_macos_exporter::native::{self, Native};
            let id = native::enumerate()?
                .into_iter()
                .find(|id| id.registry_id == registry)
                .ok_or(Error::NotFound)?;
            if storage {
                native::request_storage_access(registry)?;
            }
            let snapshot = native::inspect(
                id,
                DeviceKey {
                    id: id.device_key().id,
                    generation,
                },
            )?;
            if !storage
                && (snapshot.device.wire.class == topology::CLASS_MASS_STORAGE
                    || snapshot
                        .device
                        .configurations
                        .iter()
                        .flat_map(|c| &c.interfaces)
                        .any(|i| i.class.class == topology::CLASS_MASS_STORAGE))
            {
                return Err(Error::Denied);
            }
            let device = snapshot.device.clone();
            let native_budget = budget.clone();
            let backend = exporter::Backend::new(device.clone(), budget, move || {
                Native::open(snapshot, true, native_budget)
            })?;
            Ok((device, Box::new(backend)))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (registry, storage, generation, budget);
            Err(Error::Unsupported)
        }
    }
    fn importer(
        &mut self,
        descriptors: DescriptorSet,
        budget: &Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        #[cfg(windows)]
        {
            let backend = knightbus_windows_importer::backend::new(
                || Ok(knightbus_windows_importer::native::Controller::owned()),
                descriptors,
                budget.clone(),
            )?;
            Ok(Box::new(backend))
        }
        #[cfg(not(windows))]
        {
            let _ = (descriptors, budget);
            Err(Error::Unsupported)
        }
    }
}
