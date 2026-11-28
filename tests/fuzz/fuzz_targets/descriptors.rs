#![no_main]
use knightbus_usb::{self as usb, Speed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&speed, bytes)) = data.split_first() else { return; };
    let Ok(speed) = Speed::try_from(u32::from(speed)) else { return; };
    let _ = usb::validate_bos(bytes, speed);
    let _ = knightbus_core::descriptors::configuration(bytes);
    if bytes.len() >= usb::device::BYTES {
        let (device, config) = bytes.split_at(usb::device::BYTES);
        let _ = usb::validate(device, config, speed);
    }
});
