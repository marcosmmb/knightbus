//! Capture consent checks shared by every native exporter provider.
use knightbus_core::{platform::Capture, *};

fn device() -> Device {
    let descriptor = [18, 1, 0, 2, 0, 0, 0, 64, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1];
    let configuration = vec![9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xff, 0, 0, 0];
    descriptors::device(
        DeviceKey {
            id: DeviceId(1),
            generation: 2,
        },
        descriptors::Address {
            path: b"fixture",
            bus: 1,
            device: 1,
        },
        topology::Speed::High as u32,
        &descriptor,
        &[configuration],
        1,
    )
    .unwrap()
}

#[test]
fn storage_consent_covers_device_class_and_composite_interfaces() {
    let capture = Capture {
        registry: 1,
        generation: 2,
        storage_unmounted: false,
    };
    let ordinary = device();
    assert_eq!(capture.validate(&ordinary), Ok(()));
    let mut device_class = ordinary.clone();
    device_class.wire.class = topology::CLASS_MASS_STORAGE;
    let mut interface_class = ordinary;
    interface_class.configurations[0].interfaces[0].class.class = topology::CLASS_MASS_STORAGE;
    for storage in [device_class, interface_class] {
        assert_eq!(capture.validate(&storage), Err(Error::Denied));
        assert_eq!(
            Capture {
                storage_unmounted: true,
                ..capture
            }
            .validate(&storage),
            Ok(())
        );
    }
}

#[test]
fn storage_consent_does_not_allow_zero_capture_generation() {
    let capture = Capture {
        registry: 1,
        generation: 0,
        storage_unmounted: true,
    };
    assert_eq!(capture.validate(&device()), Err(Error::Invalid));
}
