//! Bounded splitting of the Linux sysfs descriptor file; validation is shared.
use knightbus_core::{Device, DeviceKey, Error, Result, descriptors};
use knightbus_usb as usb;

/// Largest complete sysfs descriptor file accepted before allocation.
pub const MAX_DESCRIPTORS: usize =
    usb::device::BYTES + crate::MAX_CONFIGURATIONS * usb::MAX_CONFIGURATION;

/// Parse the device descriptor and each complete configuration, rejecting tails.
pub fn device(
    key: DeviceKey,
    address: descriptors::Address<'_>,
    speed: u32,
    active: u8,
    bytes: &[u8],
) -> Result<Device> {
    if bytes.len() < usb::device::BYTES || bytes.len() > MAX_DESCRIPTORS {
        return Err(Error::Invalid);
    }
    let (descriptor, mut remaining) = bytes.split_at(usb::device::BYTES);
    let count = usize::from(descriptor[usb::device::CONFIGURATIONS]);
    if count == 0 || count > crate::MAX_CONFIGURATIONS {
        return Err(Error::Unsupported);
    }
    let mut configurations = Vec::with_capacity(count);
    for _ in 0..count {
        if remaining.len() < usb::configuration::BYTES {
            return Err(Error::Invalid);
        }
        let length = usize::from(usb::u16_at(remaining, usb::configuration::TOTAL_LENGTH));
        if length < usb::configuration::BYTES || length > remaining.len() {
            return Err(Error::Invalid);
        }
        configurations.push(remaining[..length].to_vec());
        remaining = &remaining[length..];
    }
    if !remaining.is_empty() {
        return Err(Error::Invalid);
    }
    descriptors::device(key, address, speed, descriptor, &configurations, active)
}

/// sysfs expresses negotiated speeds in Mbit/s, unlike USB/IP's integer tags.
pub fn speed(value: &str) -> Result<usb::Speed> {
    match value.trim() {
        "1.5" => Ok(usb::Speed::Low),
        "12" => Ok(usb::Speed::Full),
        "480" => Ok(usb::Speed::High),
        "5000" => Ok(usb::Speed::Super),
        "10000" | "20000" => Ok(usb::Speed::SuperPlus),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(bytes: &[u8]) -> Result<Device> {
        device(
            DeviceKey {
                id: knightbus_core::DeviceId(1),
                generation: 1,
            },
            descriptors::Address {
                path: b"/sys/devices/usb1/1-1",
                bus: 1,
                device: 2,
            },
            usb::Speed::Full as u32,
            1,
            bytes,
        )
    }
    fn fixture() -> Vec<u8> {
        vec![
            18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 25, 0, 1, 1, 0, 0x80,
            50, 9, 4, 0, 0, 1, 0xff, 0, 0, 0, 7, 5, 0x81, 2, 64, 0, 0,
        ]
    }
    #[test]
    fn sysfs_descriptors_use_the_shared_validator() {
        let bytes = fixture();
        let device = parse(&bytes).unwrap();
        assert_eq!(device.wire.vendor_id, 0x1209);
        assert_eq!(
            device.configurations[0].interfaces[0].endpoints[0].address,
            0x81
        );
        for length in 0..bytes.len() {
            assert!(parse(&bytes[..length]).is_err());
        }
        let mut tail = bytes.clone();
        tail.push(0);
        assert!(parse(&tail).is_err());
        let mut invalid = bytes;
        invalid[usb::device::BYTES + usb::configuration::TOTAL_LENGTH] = 0;
        assert!(parse(&invalid).is_err());
    }
    #[test]
    fn speed_mapping_does_not_confuse_libusb_and_usbip_codes() {
        assert_eq!(speed("5000\n"), Ok(usb::Speed::Super));
        assert_eq!(speed("10000"), Ok(usb::Speed::SuperPlus));
        assert_eq!(speed("0"), Err(Error::Unsupported));
        assert_eq!(speed("480garbage"), Err(Error::Unsupported));
    }
}
