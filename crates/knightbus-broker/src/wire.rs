use knightbus_core::{usbip, *};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub(crate) const MAX_DEVICES: usize = Config::DEFAULT_DEVICE_LIMIT;
// Preparing a replacement precedes Group::insert dropping the old proxy.
pub(crate) const MAX_HANDLES: usize = MAX_DEVICES * 2;
pub(crate) const MAX_REQUESTS: usize = Capabilities::MAX_REQUESTS;
const MAX_TRANSFER: usize = 1024 * 1024;
const MAX_ISO: usize = 1024;
// JSON's decimal byte arrays need at most four bytes per binary byte. Leave
// bounded room for the envelope, original ISO layout and control metadata.
const MAX_FRAME: usize = 4 * (MAX_TRANSFER + MAX_ISO * usbip::ISO_PACKET_BYTES) + 4096;
const LENGTH_BYTES: usize = size_of::<u32>();
const LIMITS: usbip::Limits = usbip::Limits {
    frame_bytes: MAX_TRANSFER + MAX_ISO * usbip::ISO_PACKET_BYTES + usbip::TRANSFER_HEADER_LEN,
    transfer_bytes: MAX_TRANSFER,
    devices: MAX_DEVICES,
    iso_packets: MAX_ISO,
};
pub(crate) const MAX_TRANSFER_FRAME: usize = LIMITS.frame_bytes;
pub(crate) fn sequence(frame: &[u8]) -> Result<u32> {
    let (header, total) = usbip::submit_header(frame, LIMITS).map_err(|_| Error::Invalid)?;
    if total != frame.len() || header.seqnum == 0 {
        return Err(Error::Invalid);
    }
    Ok(header.seqnum)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Session(pub u64, pub u64);
impl From<SessionId> for Session {
    fn from(id: SessionId) -> Self {
        Self(id.epoch, id.serial)
    }
}
impl TryFrom<Session> for SessionId {
    type Error = Error;
    fn try_from(id: Session) -> Result<Self> {
        if id.0 == 0 || id.1 == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            epoch: id.0,
            serial: id.1,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Request {
    Inspect {
        id: u64,
        registry: u64,
    },
    Export {
        id: u64,
        registry: u64,
        storage: bool,
    },
    Claim {
        handle: u64,
        session: Session,
    },
    Submit {
        handle: u64,
        session: Session,
        frame: Vec<u8>,
    },
    Cancel {
        handle: u64,
        session: Session,
        sequence: u32,
    },
    Release {
        handle: u64,
        session: Session,
    },
    Import {
        id: u64,
        device: Vec<u8>,
        descriptor: Vec<u8>,
        configuration: Vec<u8>,
        bos: Vec<u8>,
        speed: u32,
    },
    Attach {
        handle: u64,
        session: Session,
    },
    Complete {
        handle: u64,
        session: Session,
        sequence: u32,
        frame: Vec<u8>,
    },
    Detach {
        handle: u64,
        session: Session,
    },
    Close {
        handle: u64,
    },
    Bound {
        device: u64,
        inode: u64,
    },
    Shutdown {
        error: Option<Error>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Event {
    Opened {
        id: u64,
        result: Result<(u64, Vec<u8>)>,
    },
    Claimed {
        handle: u64,
        result: Result<()>,
    },
    Released {
        handle: u64,
        result: Result<()>,
    },
    Completed {
        handle: u64,
        sequence: u32,
        frame: Vec<u8>,
    },
    Rejected {
        handle: u64,
        sequence: u32,
        error: Error,
    },
    Removed {
        handle: u64,
    },
    Attached {
        handle: u64,
        result: Result<()>,
    },
    Transfer {
        handle: u64,
        frame: Vec<u8>,
    },
    Cancelled {
        handle: u64,
        sequence: u32,
    },
    Detached {
        handle: u64,
        result: Result<()>,
    },
    Closed {
        handle: u64,
    },
    Retired,
}

pub(crate) fn read<T: serde::de::DeserializeOwned>(input: &mut impl Read) -> Result<T> {
    let mut length = [0; LENGTH_BYTES];
    input
        .read_exact(&mut length)
        .map_err(|_| Error::Unavailable)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::Exhausted)?;
    bytes.resize(length, 0);
    input
        .read_exact(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
}

pub(crate) fn write(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    // The writer itself is capped, including a value constructed locally.
    struct Limited(Vec<u8>);
    impl Write for Limited {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_FRAME.saturating_sub(self.0.len()) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut bytes = Limited(Vec::new());
    serde_json::to_writer(&mut bytes, value).map_err(|_| Error::Invalid)?;
    output
        .write_all(&(bytes.0.len() as u32).to_be_bytes())
        .and_then(|()| output.write_all(&bytes.0))
        .and_then(|()| output.flush())
        .map_err(|_| Error::Unavailable)
}

pub(crate) fn device_bytes(device: &Device) -> Result<Vec<u8>> {
    knightbus_ipc::encode_response(&Response {
        id: 1,
        result: Ok(Reply::Inspection(Box::new(device.clone()))),
    })
}
pub(crate) fn device(bytes: &[u8]) -> Result<Device> {
    match knightbus_ipc::decode_response(bytes)?.result? {
        Reply::Inspection(device) => Ok(*device),
        _ => Err(Error::Invalid),
    }
}
pub(crate) fn submit_bytes(transfer: &Transfer) -> Result<Vec<u8>> {
    let data = if transfer.header().direction == usbip::Direction::Out {
        transfer.buffer().to_vec()
    } else {
        Vec::new()
    };
    let submit = transfer
        .header()
        .with_payload(data, transfer.layout().to_vec());
    usbip::encode(&usbip::Message::Submit(submit), LIMITS, &mut |_| Ok(()))
        .map_err(|_| Error::Invalid)
}
pub(crate) fn transfer(bytes: &[u8], budget: &Budget) -> Result<Transfer> {
    let (message, used) = usbip::decode(bytes, usbip::Context::Requests, LIMITS, &mut |_| Ok(()))
        .map_err(|_| Error::Invalid)?;
    if used != bytes.len() {
        return Err(Error::Invalid);
    }
    let usbip::Message::Submit(submit) = message else {
        return Err(Error::Invalid);
    };
    let mut transfer = Transfer::new(budget, (&submit).into(), &submit.iso_packets)?;
    if submit.direction == usbip::Direction::Out {
        transfer.buffer_mut().copy_from_slice(&submit.data);
    }
    Ok(transfer)
}
pub(crate) fn completion_bytes(done: &Completion) -> Result<Vec<u8>> {
    let mut data = vec![
        0;
        if done.transfer.header().direction == usbip::Direction::In {
            done.actual_length as usize
        } else {
            0
        }
    ];
    done.copy_payload(&mut data)?;
    let reply = usbip::ReturnSubmit {
        request: done.reply_context(),
        status: done.status,
        actual_length: done.actual_length,
        start_frame: done.start_frame,
        number_of_packets: done.transfer.header().number_of_packets,
        error_count: done
            .transfer
            .packets()
            .iter()
            .filter(|p| p.status != 0)
            .count() as u32,
        data,
        iso_packets: done.transfer.packets().to_vec(),
    };
    usbip::encode(
        &usbip::Message::ReturnSubmit(reply),
        LIMITS,
        &mut |_| Ok(()),
    )
    .map_err(|_| Error::Invalid)
}
pub(crate) fn completion(bytes: &[u8], transfer: Transfer) -> Result<Completion> {
    let (message, used) = usbip::decode(
        bytes,
        usbip::Context::Replies(Some(transfer.header().into())),
        LIMITS,
        &mut |_| Ok(()),
    )
    .map_err(|_| Error::Invalid)?;
    if used != bytes.len() {
        return Err(Error::Invalid);
    }
    let usbip::Message::ReturnSubmit(reply) = message else {
        return Err(Error::Invalid);
    };
    Completion::from_reply(transfer, &reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::{budget, transfer as request};
    #[test]
    fn framing_rejects_zero_oversized_truncated_unknown_and_trailing_json() {
        for length in [0, MAX_FRAME as u32 + 1, u32::MAX] {
            assert_eq!(
                read::<Request>(&mut &length.to_be_bytes()[..]).unwrap_err(),
                Error::Invalid
            );
        }
        let mut bytes = Vec::new();
        write(&mut bytes, &Request::Shutdown { error: None }).unwrap();
        assert!(matches!(
            read::<Request>(&mut &bytes[..]).unwrap(),
            Request::Shutdown { error: None }
        ));
        bytes.pop();
        assert_eq!(
            read::<Request>(&mut &bytes[..]).unwrap_err(),
            Error::Unavailable
        );
        for invalid in [
            r#"{"Execute":{"path":"/bin/sh"}}"#,
            r#""Shutdown" "Shutdown""#,
            r#"{"Close":{"handle":1,"unexpected":true}}"#,
        ] {
            let mut frame = (invalid.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(invalid.as_bytes());
            assert_eq!(
                read::<Request>(&mut &frame[..]).unwrap_err(),
                Error::Invalid
            );
        }
    }
    #[test]
    fn completion_uses_the_original_transfer_and_rejects_forged_correlation() {
        let parent = budget();
        let child = budget();
        let original = request(&child, 19);
        let mut native = transfer(&submit_bytes(&original).unwrap(), &parent).unwrap();
        native.buffer_mut().copy_from_slice(b"response");
        let frame = completion_bytes(&Completion {
            transfer: native,
            status: 0,
            actual_length: 8,
            start_frame: 0,
        })
        .unwrap();
        let result = completion(&frame, original).unwrap();
        assert_eq!(result.transfer.buffer(), b"response");
        assert_eq!(result.transfer.header().seqnum, 19);
        assert!(completion(&frame, request(&child, 20)).is_err());
        let mut concatenated = frame.clone();
        concatenated.extend_from_slice(&frame);
        assert!(completion(&concatenated, request(&child, 19)).is_err());
        drop(result);
        assert_eq!(parent.usage().requests, 0);
        assert_eq!(child.usage().requests, 0);
    }
    #[test]
    fn transfer_roundtrip_retains_iso_offsets_and_both_directions() {
        for direction in [usbip::Direction::In, usbip::Direction::Out] {
            let budget = budget();
            let layout = [
                usbip::IsoPacket {
                    offset: 0,
                    length: 4,
                    actual_length: 0,
                    status: 0,
                },
                usbip::IsoPacket {
                    offset: 8,
                    length: 4,
                    actual_length: 0,
                    status: 0,
                },
            ];
            let mut header = *request(&budget, 1).header();
            header.direction = direction;
            header.number_of_packets = 2;
            header.transfer_buffer_length = 12;
            header.transfer_flags = usbip::ISO_ASAP;
            let mut original = Transfer::new(&budget, header, &layout).unwrap();
            if direction == usbip::Direction::Out {
                original.buffer_mut().fill(7);
            }
            let decoded = transfer(&submit_bytes(&original).unwrap(), &budget).unwrap();
            assert_eq!(decoded.header(), original.header());
            assert_eq!(decoded.layout(), original.layout());
            assert_eq!(decoded.buffer(), original.buffer());
        }
    }
}
