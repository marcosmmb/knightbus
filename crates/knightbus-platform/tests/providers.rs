//! Exercise the selected real provider without attaching or capturing hardware.
use knightbus_core::*;

const RESOURCES: ResourceLimits = ResourceLimits {
    bytes: 96 * 1024 * 1024,
    requests: Capabilities::MAX_REQUESTS,
};

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
#[test]
fn invalid_capture_is_rejected_before_native_discovery_or_consent() {
    let budget = Budget::new(RESOURCES);
    let capture = platform::Capture {
        registry: 0,
        generation: 0,
        storage_unmounted: true,
    };
    assert_eq!(
        knightbus_platform::exporter()
            .unwrap()
            .prepare(capture, &budget)
            .err(),
        Some(Error::Invalid)
    );
    assert_eq!(budget.usage(), Usage::default());
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn importer_creation_is_lazy_and_releases_unattached_resources() {
    let provider = knightbus_platform::importer().unwrap();
    let device = [18, 1, 0, 2, 0, 0, 0, 64, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1];
    let config = [9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xff, 0, 0, 0];
    for bytes in [RESOURCES.bytes, device.len() + config.len()] {
        let budget = Budget::new(ResourceLimits { bytes, ..RESOURCES });
        let descriptors =
            DescriptorSet::new(&budget, &device, &config, &[], topology::Speed::High).unwrap();
        let backend = provider.create(descriptors, budget.clone());
        if bytes == RESOURCES.bytes {
            // This succeeds without controller access: construction is lazy.
            assert!(backend.is_ok());
            assert!(budget.usage().bytes > 0);
        } else {
            assert_eq!(backend.as_ref().err(), Some(&Error::Exhausted));
        }
        drop(backend);
        assert_eq!(budget.usage(), Usage::default());
    }
}
