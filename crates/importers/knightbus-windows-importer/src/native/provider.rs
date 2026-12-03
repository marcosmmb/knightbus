//! Virtual-controller setup through the shared provider contract.
use knightbus_core::{platform::ImporterProvider, *};
/// Native virtual-controller provider.
pub struct Provider;
impl ImporterProvider for Provider {
    fn capabilities(&self) -> Capabilities {
        crate::backend::CAPABILITIES
    }
    fn available(&self) -> Result<bool> {
        crate::native::driver_staged()
    }
    fn create(
        &self,
        descriptors: DescriptorSet,
        budget: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        self.capabilities().descriptors(&descriptors)?;
        Ok(Box::new(crate::backend::new(
            || Ok(crate::native::Controller::owned()),
            descriptors,
            budget,
        )?))
    }
    fn guidance(&self, status: Option<host::DriverStatus>) -> &'static str {
        match status {
            Some(host::DriverStatus::Missing) => {
                "The KnightBus USB driver is missing. Install a Windows-trusted driver package, then restart the service."
            }
            Some(host::DriverStatus::Staged) => {
                "A compatible driver package is staged. Driver ABI, load policy and controller access are checked at attachment."
            }
            _ => {
                "The Windows driver store could not be checked. Repair the installed service and retry."
            }
        }
    }
}
