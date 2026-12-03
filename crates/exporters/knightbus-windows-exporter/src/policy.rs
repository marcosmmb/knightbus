//! Pure admission and native-result validation, also tested off Windows.
use knightbus_core::{Device, Error, Result, usbip::status};
use knightbus_usb as usb;

// USBD_STATUS codes from the Windows USB driver ABI. Keep transport statuses separate.
const USBD_SUCCESS: u64 = 0;
const USBD_STALL: u64 = 0xc0000004;
const USBD_NOT_RESPONDING: u64 = 0xc0000005;
const USBD_OVERRUN: u64 = 0xc0000008;
const USBD_UNDERRUN: u64 = 0xc0000009;
const USBD_DEVICE_GONE: u64 = 0xc0007000;
const USBD_CANCELLED: u64 = 0xc0010000;
const USBD_TIMEOUT: u64 = 0xc0006000;

pub(crate) fn status(code: u64) -> i32 {
    match code {
        USBD_SUCCESS | USBD_UNDERRUN => status::SUCCESS,
        USBD_STALL => status::PIPE,
        USBD_NOT_RESPONDING | USBD_DEVICE_GONE => status::NO_DEVICE,
        USBD_OVERRUN => status::OVERFLOW,
        USBD_CANCELLED => status::CANCELLED,
        USBD_TIMEOUT => status::TIMED_OUT,
        _ => status::IO,
    }
}
pub(crate) fn length(actual: u64, capacity: usize) -> Result<usize> {
    let actual = usize::try_from(actual).map_err(|_| Error::Invalid)?;
    if actual > capacity {
        return Err(Error::Invalid);
    }
    Ok(actual)
}
pub(crate) fn admit(device: &Device) -> Result<()> {
    crate::CAPABILITIES.device(device)?;
    if device.configurations.len() != 1 || device.wire.configuration == 0 {
        return Err(Error::Unsupported);
    }
    // Consent alone cannot prove that Windows volumes are safely dismounted.
    // Reject every storage interface until volume-to-USB verification exists.
    if device.wire.class == usb::CLASS_MASS_STORAGE
        || device
            .configurations
            .iter()
            .flat_map(|c| &c.interfaces)
            .any(|i| i.class.class == usb::CLASS_MASS_STORAGE)
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}
pub(crate) fn pack_iso(
    transfer: &knightbus_core::Transfer,
    packed: &mut [u8],
    lengths: &mut [u64],
) -> Result<()> {
    if lengths.len() != transfer.layout().len() {
        return Err(Error::Invalid);
    }
    let mut offset = 0;
    for (i, packet) in transfer.layout().iter().enumerate() {
        let end = offset + packet.length as usize;
        let destination = packed.get_mut(offset..end).ok_or(Error::Invalid)?;
        if transfer.header().direction == knightbus_core::usbip::Direction::Out {
            destination.copy_from_slice(
                &transfer.buffer()
                    [packet.offset as usize..(packet.offset + packet.length) as usize],
            );
        }
        lengths[i] = u64::from(packet.length);
        offset = end;
    }
    if offset != packed.len() {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(crate) fn finish_iso(
    transfer: &mut knightbus_core::Transfer,
    packed: &[u8],
    results: impl Iterator<Item = (u64, u64)>,
    os_status: i32,
) -> u32 {
    let mut offset = 0;
    let mut total = 0;
    for (i, (actual, native_status)) in results.enumerate() {
        let layout = transfer.layout()[i].clone();
        let (length, packet_status) = if os_status != 0 {
            (0, os_status)
        } else {
            match length(actual, layout.length as usize) {
                Ok(length) => (length, status(native_status)),
                Err(_) => (0, status::OVERFLOW),
            }
        };
        if transfer.header().direction == knightbus_core::usbip::Direction::In {
            transfer.buffer_mut()[layout.offset as usize..layout.offset as usize + length]
                .copy_from_slice(&packed[offset..offset + length]);
        }
        transfer.packets_mut()[i].actual_length = length as u32;
        transfer.packets_mut()[i].status = packet_status;
        total += length as u32;
        offset += layout.length as usize;
    }
    total
}
// Bus-reported IDs without a unique serial get a Windows parent prefix.
pub(crate) fn pnp_candidate(device: &str, instance: &str, candidate: &str) -> bool {
    let Some((base, suffix)) = candidate.rsplit_once('\\') else {
        return false;
    };
    base.eq_ignore_ascii_case(device)
        && (suffix.eq_ignore_ascii_case(instance)
            || suffix
                .to_ascii_lowercase()
                .ends_with(&format!("&{}", instance.to_ascii_lowercase())))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isochronous_packing_preserves_gaps_and_individual_results() {
        use knightbus_core::{
            Budget, ResourceLimits, Transfer,
            usbip::{Direction, IsoPacket, SubmitHeader},
        };
        let budget = Budget::new(ResourceLimits {
            bytes: 4096,
            requests: 1,
        });
        let header = SubmitHeader {
            seqnum: 1,
            device_id: 1,
            direction: Direction::Out,
            endpoint: 1,
            transfer_flags: knightbus_core::usbip::ISO_ASAP,
            transfer_buffer_length: 12,
            start_frame: 0,
            number_of_packets: 2,
            interval: 1,
            setup: [0; 8],
        };
        let packets = [
            IsoPacket {
                offset: 2,
                length: 3,
                actual_length: 0,
                status: 0,
            },
            IsoPacket {
                offset: 8,
                length: 4,
                actual_length: 0,
                status: 0,
            },
        ];
        let mut transfer = Transfer::new(&budget, header, &packets).unwrap();
        transfer
            .buffer_mut()
            .copy_from_slice(&[0, 0, 1, 2, 3, 0, 0, 0, 4, 5, 6, 7]);
        let mut packed = [0; 7];
        let mut lengths = [0; 2];
        pack_iso(&transfer, &mut packed, &mut lengths).unwrap();
        assert_eq!(packed, [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(lengths, [3, 4]);
        assert!(pack_iso(&transfer, &mut [0; 6], &mut lengths).is_err());
        drop(transfer);
        let mut transfer = Transfer::new(
            &budget,
            SubmitHeader {
                direction: Direction::In,
                ..header
            },
            &packets,
        )
        .unwrap();
        assert_eq!(
            finish_iso(
                &mut transfer,
                &packed,
                [(2, USBD_SUCCESS), (u64::MAX, USBD_SUCCESS)].into_iter(),
                0
            ),
            2
        );
        assert_eq!(&transfer.buffer()[2..5], &[1, 2, 0]);
        assert_eq!(transfer.packets()[1].status, status::OVERFLOW);
        assert_eq!(
            finish_iso(
                &mut transfer,
                &packed,
                [(3, USBD_SUCCESS), (4, USBD_SUCCESS)].into_iter(),
                status::CANCELLED
            ),
            0
        );
        assert!(
            transfer
                .packets()
                .iter()
                .all(|p| p.status == status::CANCELLED && p.actual_length == 0)
        );
        drop(transfer);
        assert_eq!(budget.usage(), knightbus_core::Usage::default());
    }
    #[test]
    fn pnp_matching_requires_device_and_delimited_instance_identity() {
        assert!(pnp_candidate(
            r"USB\VID_1209&PID_4B01",
            "1",
            r"USB\VID_1209&PID_4B01\2&ABC&0&1"
        ));
        assert!(!pnp_candidate(
            r"USB\VID_1209&PID_4B01",
            "1",
            r"USB\VID_1209&PID_4B01\2&ABC&0&11"
        ));
        assert!(!pnp_candidate(
            r"USB\VID_1209&PID_4B01",
            "1",
            r"USB\VID_FFFF&PID_4B01\2&ABC&0&1"
        ));
    }
    #[test]
    fn completion_statuses_and_lengths_do_not_hide_native_failures() {
        assert_eq!(status(USBD_STALL), status::PIPE);
        assert_eq!(status(USBD_CANCELLED), status::CANCELLED);
        assert_eq!(status(USBD_DEVICE_GONE), status::NO_DEVICE);
        assert_eq!(status(USBD_TIMEOUT), status::TIMED_OUT);
        assert_eq!(status(USBD_UNDERRUN), status::SUCCESS);
        assert_eq!(status(u64::MAX), status::IO);
        assert_eq!(length(8, 8), Ok(8));
        assert!(length(9, 8).is_err());
        assert!(length(u64::MAX, 8).is_err());
    }
    fn device(class: u8, interface: u8) -> Device {
        let raw = [
            18, 1, 0, 2, class, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1,
        ];
        let config = vec![
            9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, interface, 0, 0, 0,
        ];
        knightbus_core::descriptors::device(
            knightbus_core::DeviceKey {
                id: knightbus_core::DeviceId(1),
                generation: 1,
            },
            knightbus_core::descriptors::Address {
                path: b"test",
                bus: 1,
                device: 1,
            },
            usb::Speed::High as u32,
            &raw,
            &[config],
            1,
        )
        .unwrap()
    }
    #[test]
    fn storage_is_rejected_in_device_and_composite_interface_classes() {
        assert!(admit(&device(0, 3)).is_ok());
        assert_eq!(
            admit(&device(usb::CLASS_MASS_STORAGE, 3)),
            Err(Error::Unsupported)
        );
        assert_eq!(
            admit(&device(0, usb::CLASS_MASS_STORAGE)),
            Err(Error::Unsupported)
        );
    }
    #[test]
    fn unsupported_configurations_are_rejected_before_capture() {
        let mut d = device(0, 3);
        d.wire.configurations = 2;
        assert_eq!(admit(&d), Err(Error::Unsupported));
        d.wire.configurations = 1;
        d.wire.configuration = 0;
        assert_eq!(admit(&d), Err(Error::Unsupported));
    }
}
