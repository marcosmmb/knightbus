//! Virtual-controller setup through the shared provider contract.
use knightbus_core::{platform::ImporterProvider, *};
/// Native virtual-controller provider.
pub struct Provider;
impl ImporterProvider for Provider {
    fn capabilities(&self) -> Capabilities {
        crate::CAPABILITIES
    }
    fn available(&self) -> Result<bool> {
        crate::native::available()
    }
    fn create(
        &self,
        descriptors: DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        self.capabilities().descriptors(&descriptors)?;
        let native_budget = budget.clone();
        Ok(Box::new(importer::Backend::new(
            move || crate::native::Controller::new(&native_budget),
            descriptors,
            budget,
        )?))
    }
    fn guidance(&self, status: Option<host::DriverStatus>) -> &'static str {
        let _ = status;
        "Linux import requires loading vhci_hcd and write access to its sysfs attach attribute; the service does not load modules or elevate privileges."
    }
}
