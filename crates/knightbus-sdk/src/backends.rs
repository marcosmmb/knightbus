//! Compose native providers with optional privileged proxies. No OS selection here.
use knightbus_core::{platform::*, *};

pub(crate) fn list(inventory: Inventory) -> Result<Vec<PhysicalDevice>> {
    knightbus_platform::exporter()
        .ok_or(Error::Unsupported)?
        .list(inventory)
}
pub(crate) fn inspect(registry: u64) -> Result<Device> {
    let provider = knightbus_platform::exporter().ok_or(Error::Unsupported)?;
    if knightbus_platform::broker_exporter().is_some()
        && let Some(broker) = knightbus_broker::client::inherited()
    {
        return broker.inspect(registry);
    }
    provider.inspect(registry)
}
// Only this small proxy interface is needed for setup. Keeping it injectable
// lets tests prove that a rejected broker call never falls back to native access.
trait Privileged {
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport>;
    fn importer(
        &self,
        device: &Device,
        descriptors: &DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>>;
}
impl Privileged for knightbus_broker::client::Client {
    fn prepare(&self, capture: Capture, budget: &Budget) -> Result<PreparedExport> {
        let (device, backend) =
            self.exporter(capture.registry, capture.storage_unmounted, budget.clone())?;
        Ok(PreparedExport {
            device,
            name: None,
            backend: Box::new(backend),
        })
    }
    fn importer(
        &self,
        device: &Device,
        descriptors: &DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        Ok(Box::new(self.importer(device, descriptors, budget)?))
    }
}
pub(crate) fn prepare(capture: Capture, budget: &Budget) -> Result<PreparedExport> {
    let provider = knightbus_platform::exporter().ok_or(Error::Unsupported)?;
    let broker = knightbus_broker::client::inherited()
        .filter(|_| knightbus_platform::broker_exporter().is_some());
    prepare_with(
        provider,
        broker.map(|b| b as &dyn Privileged),
        capture,
        budget,
    )
}
fn prepare_with(
    provider: &dyn ExporterProvider,
    broker: Option<&dyn Privileged>,
    capture: Capture,
    budget: &Budget,
) -> Result<PreparedExport> {
    if let Some(broker) = broker {
        // The broker owns its generation counter; never replace that identity
        // with the unprivileged host's locally allocated capture generation.
        let mut prepared = broker.prepare(capture, budget)?;
        prepared.name = provider.list(Inventory::All).ok().and_then(|devices| {
            devices
                .into_iter()
                .find(|id| id.registry == capture.registry)
                .and_then(|id| id.name)
        });
        return Ok(prepared);
    }
    provider.prepare(capture, budget)
}
pub(crate) fn importer(
    device: &Device,
    descriptors: DescriptorSet,
    budget: Budget,
) -> Result<Box<dyn ImporterBackend + Send>> {
    let provider = knightbus_platform::importer().ok_or(Error::Unsupported)?;
    let broker = knightbus_broker::client::inherited()
        .filter(|_| knightbus_platform::broker_importer().is_some());
    importer_with(
        provider,
        broker.map(|b| b as &dyn Privileged),
        device,
        descriptors,
        budget,
    )
}
fn importer_with(
    provider: &dyn ImporterProvider,
    broker: Option<&dyn Privileged>,
    device: &Device,
    descriptors: DescriptorSet,
    budget: Budget,
) -> Result<Box<dyn ImporterBackend + Send>> {
    provider.capabilities().descriptors(&descriptors)?;
    if let Some(broker) = broker {
        return broker.importer(device, &descriptors, budget);
    }
    provider.create(descriptors, budget)
}
pub(crate) fn capture_ready() -> bool {
    knightbus_platform::broker_exporter().is_some()
        && knightbus_broker::client::inherited().is_some()
}
pub(crate) fn driver_status() -> Option<host::DriverStatus> {
    knightbus_platform::importer().map(|provider| match provider.available() {
        Ok(true) => host::DriverStatus::Staged,
        Ok(false) => host::DriverStatus::Missing,
        Err(_) => host::DriverStatus::Unavailable,
    })
}
pub(crate) fn prerequisites(driver: Option<host::DriverStatus>) -> String {
    let mut guidance = Vec::new();
    if let Some(provider) = knightbus_platform::exporter() {
        guidance.push(provider.guidance(capture_ready()));
    }
    if let Some(provider) = knightbus_platform::importer() {
        guidance.push(provider.guidance(driver));
    }
    if guidance.is_empty() {
        guidance.push("No native exporter or importer is available in this build.");
    }
    guidance.join(" ")
}

#[cfg(test)]
mod tests;
