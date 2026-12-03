use knightbus_core::{platform::Capture, *};
pub(crate) struct Native;
impl super::server::Factory for Native {
    fn inspect(&mut self, registry: u64) -> Result<Device> {
        knightbus_platform::broker_exporter()
            .ok_or(Error::Unsupported)?
            .inspect(registry)
    }
    fn exporter(
        &mut self,
        registry: u64,
        storage: bool,
        generation: u64,
        budget: &Budget,
    ) -> Result<(Device, Box<dyn ExporterBackend + Send>)> {
        let prepared = knightbus_platform::broker_exporter()
            .ok_or(Error::Unsupported)?
            .prepare(
                Capture {
                    registry,
                    storage_unmounted: storage,
                    generation,
                },
                budget,
            )?;
        Ok((prepared.device, prepared.backend))
    }
    fn importer(
        &mut self,
        descriptors: DescriptorSet,
        budget: &Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        knightbus_platform::broker_importer()
            .ok_or(Error::Unsupported)?
            .create(descriptors, budget.clone())
    }
}
