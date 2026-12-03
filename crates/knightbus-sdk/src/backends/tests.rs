use super::*;
use std::sync::Mutex;

const DEVICE: &[u8] = &[18, 1, 0, 2, 0, 0, 0, 64, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1];
const CONFIGURATION: &[u8] = &[9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xff, 0, 0, 0];
const CAPTURE: Capture = Capture {
    registry: 7,
    generation: 9,
    storage_unmounted: true,
};
const BROKER_GENERATION: u64 = 42;
const LIMITS: ResourceLimits = ResourceLimits {
    bytes: 64 * 1024,
    requests: 4,
};
const CAPS: Capabilities = Capabilities {
    transfer_bytes: 1024,
    requests: 4,
    iso_packets: 0,
    speeds: topology::Speed::ALL_MASK,
    descriptor_bytes: 4096,
    configurations: 1,
    remote_wakeup: false,
};
fn device(generation: u64) -> Device {
    descriptors::device(
        DeviceKey {
            id: DeviceId(CAPTURE.registry),
            generation,
        },
        descriptors::Address {
            path: b"test",
            bus: 1,
            device: 1,
        },
        topology::Speed::High as u32,
        DEVICE,
        &[CONFIGURATION.to_vec()],
        1,
    )
    .unwrap()
}
fn descriptors(budget: &Budget) -> DescriptorSet {
    DescriptorSet::new(budget, DEVICE, CONFIGURATION, &[], topology::Speed::High).unwrap()
}
fn prepared(generation: u64) -> PreparedExport {
    PreparedExport {
        device: device(generation),
        name: Some("prepared name".into()),
        backend: Box::new(exporter::Group::default()),
    }
}
struct Provider {
    calls: Mutex<Vec<&'static str>>,
    list_error: bool,
    caps: Capabilities,
}
impl Provider {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            list_error: false,
            caps: CAPS,
        }
    }
    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
}
impl ExporterProvider for Provider {
    fn list(&self, inventory: Inventory) -> Result<Vec<PhysicalDevice>> {
        self.record("list");
        assert!(matches!(inventory, Inventory::All));
        if self.list_error {
            return Err(Error::Unavailable);
        }
        Ok(vec![
            PhysicalDevice {
                id: DeviceId(1),
                registry: 1,
                vendor: 1,
                product: 1,
                name: Some("wrong device".into()),
            },
            PhysicalDevice {
                id: DeviceId(CAPTURE.registry),
                registry: CAPTURE.registry,
                vendor: 1,
                product: 1,
                name: Some("selected name".into()),
            },
        ])
    }
    fn inspect(&self, _: u64) -> Result<Device> {
        panic!("inspection not expected during preparation")
    }
    fn prepare(&self, capture: Capture, _: &Budget) -> Result<PreparedExport> {
        self.record("prepare");
        assert_eq!(capture.registry, CAPTURE.registry);
        assert!(capture.storage_unmounted);
        Ok(prepared(capture.generation))
    }
    fn guidance(&self, _: bool) -> &'static str {
        "exporter setup"
    }
}
impl ImporterProvider for Provider {
    fn capabilities(&self) -> Capabilities {
        self.caps
    }
    fn available(&self) -> Result<bool> {
        Ok(true)
    }
    fn create(
        &self,
        descriptors: DescriptorSet,
        _: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        self.record("create");
        assert_eq!(descriptors.device(), DEVICE);
        Err(Error::Exhausted)
    }
    fn guidance(&self, _: Option<host::DriverStatus>) -> &'static str {
        "importer setup"
    }
}
struct Broker {
    denied: bool,
    calls: Mutex<Vec<&'static str>>,
}
impl Privileged for Broker {
    fn prepare(&self, capture: Capture, _: &Budget) -> Result<PreparedExport> {
        self.calls.lock().unwrap().push("prepare");
        assert_eq!(capture.registry, CAPTURE.registry);
        assert!(capture.storage_unmounted);
        if self.denied {
            return Err(Error::Denied);
        }
        Ok(prepared(BROKER_GENERATION))
    }
    fn importer(
        &self,
        device: &Device,
        descriptors: &DescriptorSet,
        _: Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        self.calls.lock().unwrap().push("importer");
        assert_eq!(device.key.generation, CAPTURE.generation);
        assert_eq!(descriptors.device(), DEVICE);
        Err(Error::Denied)
    }
}

#[test]
fn direct_export_preserves_provider_metadata_and_capture_generation() {
    let provider = Provider::new();
    let export = prepare_with(&provider, None, CAPTURE, &Budget::new(LIMITS)).unwrap();
    assert_eq!(export.device.key.generation, CAPTURE.generation);
    assert_eq!(export.name.as_deref(), Some("prepared name"));
    assert_eq!(*provider.calls.lock().unwrap(), ["prepare"]);
}

#[test]
fn broker_export_keeps_broker_generation_and_uses_selected_device_name() {
    for list_error in [false, true] {
        let provider = Provider {
            list_error,
            ..Provider::new()
        };
        let broker = Broker {
            denied: false,
            calls: Mutex::new(Vec::new()),
        };
        let export = prepare_with(&provider, Some(&broker), CAPTURE, &Budget::new(LIMITS)).unwrap();
        assert_eq!(export.device.key.generation, BROKER_GENERATION);
        assert_eq!(
            export.name.as_deref(),
            if list_error {
                None
            } else {
                Some("selected name")
            }
        );
        assert_eq!(*provider.calls.lock().unwrap(), ["list"]);
    }
}

#[test]
fn broker_denial_never_falls_back_to_native_capture_or_attachment() {
    let provider = Provider::new();
    let broker = Broker {
        denied: true,
        calls: Mutex::new(Vec::new()),
    };
    let budget = Budget::new(LIMITS);
    assert_eq!(
        prepare_with(&provider, Some(&broker), CAPTURE, &budget).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        importer_with(
            &provider,
            Some(&broker),
            &device(CAPTURE.generation),
            descriptors(&budget),
            budget.clone()
        )
        .err(),
        Some(Error::Denied)
    );
    assert!(provider.calls.lock().unwrap().is_empty());
    assert_eq!(*broker.calls.lock().unwrap(), ["prepare", "importer"]);
    assert_eq!(budget.usage().bytes, 0);
}

#[test]
fn importer_uses_native_factory_and_preserves_its_error() {
    let provider = Provider::new();
    let budget = Budget::new(LIMITS);
    assert_eq!(
        importer_with(
            &provider,
            None,
            &device(CAPTURE.generation),
            descriptors(&budget),
            budget.clone()
        )
        .err(),
        Some(Error::Exhausted)
    );
    assert_eq!(*provider.calls.lock().unwrap(), ["create"]);
    assert_eq!(budget.usage().bytes, 0);
}

#[test]
fn unsupported_descriptors_never_reach_native_or_broker_factories() {
    let provider = Provider {
        caps: Capabilities {
            speeds: 1 << topology::Speed::Low as u32,
            ..CAPS
        },
        ..Provider::new()
    };
    let broker = Broker {
        denied: false,
        calls: Mutex::new(Vec::new()),
    };
    let budget = Budget::new(LIMITS);
    for proxy in [None, Some(&broker as &dyn Privileged)] {
        assert_eq!(
            importer_with(
                &provider,
                proxy,
                &device(CAPTURE.generation),
                descriptors(&budget),
                budget.clone()
            )
            .err(),
            Some(Error::Unsupported)
        );
    }
    assert!(provider.calls.lock().unwrap().is_empty());
    assert!(broker.calls.lock().unwrap().is_empty());
    assert_eq!(budget.usage().bytes, 0);
}
