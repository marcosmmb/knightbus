//! Shared fuzz assertions, also compiled and exercised by normal offline tests.
use knightbus_usbip::*;

const FULL_LIMITS_FLAG: u8 = 0x80;
const PREFIX_BYTES: usize = 1 + 3 * std::mem::size_of::<u32>();
/// Stable corpus tags; the high bit independently chooses the normal limits.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum ContextTag {
    Management = 0,
    Requests = 1,
    RepliesIn = 2,
    RepliesOut = 3,
    ManagementRequests = 4,
    ManagementReplies = 5,
}
const CONTEXT_COUNT: u8 = ContextTag::ManagementReplies as u8 + 1;

fn inputs(data: &[u8]) -> Option<(&[u8], Context, Limits)> {
    if data.len() < PREFIX_BYTES {
        return None;
    }
    let word = |p| u32::from_be_bytes(data[p..p + 4].try_into().unwrap());
    let context = match (data[0] & !FULL_LIMITS_FLAG) % CONTEXT_COUNT {
        n if n == ContextTag::Management as u8 => Context::Management,
        n if n == ContextTag::Requests as u8 => Context::Requests,
        n if n == ContextTag::ManagementRequests as u8 => Context::ManagementRequests,
        n if n == ContextTag::ManagementReplies as u8 => Context::ManagementReplies,
        n => Context::Replies(Some(ReplyContext {
            seqnum: word(1),
            direction: if n == ContextTag::RepliesIn as u8 {
                Direction::In
            } else {
                Direction::Out
            },
            transfer_buffer_length: word(5),
            number_of_packets: word(9) as i32,
        })),
    };
    Some((
        &data[PREFIX_BYTES..],
        context,
        if data[0] & FULL_LIMITS_FLAG != 0 {
            Limits::default()
        } else {
            Limits {
                frame_bytes: 8192,
                transfer_bytes: 4096,
                devices: 8,
                iso_packets: 32,
            }
        },
    ))
}
/// Successful parses must preserve exactly their consumed bytes when encoded.
pub fn decode_target(data: &[u8]) {
    if let Some((bytes, context, limits)) = inputs(data) {
        let expected = decode(bytes, context, limits, &mut |_| Ok(()));
        let mut remaining = usize::from(data[0]) * 128 + usize::from(*data.last().unwrap()) * 64;
        let admitted = decode(bytes, context, limits, &mut |n| {
            remaining = remaining
                .checked_sub(n)
                .ok_or(Error::Limit("fuzz allocation"))?;
            Ok(())
        });
        if admitted != Err(Error::Limit("fuzz allocation")) {
            assert_eq!(admitted, expected);
        }
        if let Ok((message, consumed)) = expected {
            assert!(consumed <= bytes.len());
            assert!(consumed <= limits.frame_bytes);
            let encoded = encode(&message, limits, &mut |_| Ok(())).unwrap();
            assert_eq!(encoded, bytes[..consumed]);
            assert_eq!(
                decode(&encoded, context, limits, &mut |_| Ok(())).unwrap(),
                (message, consumed)
            );
        }
    }
}
/// Fragmentation must agree with whole-prefix parsing, including malformed input.
pub fn stream_target(data: &[u8]) {
    if let Some((bytes, context, limits)) = inputs(data) {
        let expected = decode(bytes, context, limits, &mut |_| Ok(()));
        let mut decoder = Decoder::new(context, limits);
        let mut pos = 0;
        let mut remaining = usize::from(data[0]) * 128 + usize::from(*data.last().unwrap()) * 64;
        while pos < bytes.len() {
            let end = bytes.len().min(pos + 1 + bytes[pos] as usize % 31);
            match decoder.push(&bytes[pos..end], &mut |n| {
                remaining = remaining
                    .checked_sub(n)
                    .ok_or(Error::Limit("fuzz allocation"))?;
                Ok(())
            }) {
                Ok((used, Some(message))) => {
                    assert_eq!(expected, Ok((message, pos + used)));
                    assert!(decoder.finish().is_ok());
                    return;
                }
                Ok((used, None)) => {
                    assert_eq!(used, end - pos);
                    pos += used;
                }
                Err(error) => {
                    if error != Error::Limit("fuzz allocation") {
                        assert_eq!(expected, Err(error));
                    }
                    assert_eq!(decoder.push(&[], &mut |_| Ok(())), Err(Error::Poisoned));
                    return;
                }
            }
            assert!(decoder.buffered_len() <= limits.frame_bytes);
        }
        assert!(matches!(expected, Err(Error::Incomplete(_))));
        assert_eq!(decoder.finish().is_ok(), bytes.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_contexts_are_reachable_with_either_limit_mode() {
        for (tag, expected) in [
            (ContextTag::Management, Context::Management),
            (ContextTag::Requests, Context::Requests),
            (ContextTag::ManagementRequests, Context::ManagementRequests),
            (ContextTag::ManagementReplies, Context::ManagementReplies),
        ] {
            for flag in [0, FULL_LIMITS_FLAG] {
                let mut data = [0; PREFIX_BYTES];
                data[0] = tag as u8 | flag;
                assert_eq!(inputs(&data).unwrap().1, expected);
            }
        }
        for (tag, direction) in [
            (ContextTag::RepliesIn, Direction::In),
            (ContextTag::RepliesOut, Direction::Out),
        ] {
            for flag in [0, FULL_LIMITS_FLAG] {
                let mut data = [0; PREFIX_BYTES];
                data[0] = tag as u8 | flag;
                let Context::Replies(Some(reply)) = inputs(&data).unwrap().1 else {
                    panic!()
                };
                assert_eq!(reply.direction, direction);
            }
        }
    }
}
