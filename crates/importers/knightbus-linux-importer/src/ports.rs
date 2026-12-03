//! Linux vhci sysfs status ABI, independently parsed and bounded.
use knightbus_core::{Error, Result, topology::Speed};
/// Maximum ports inspected in the primary controller's status attribute.
pub const MAX_PORTS: usize = 256;
/// Bound sysfs reads even if a path is unexpectedly replaced.
pub const MAX_STATUS_BYTES: usize = 32 * 1024;
const FIELDS: usize = 7;

/// Kernel virtual-device lifecycle values, not USB/IP management status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// Available for attachment.
    Empty = 4,
    /// Socket assigned; USB enumeration in progress.
    Enumerating = 5,
    /// Native USB device present.
    Used = 6,
    /// Kernel cleanup in progress after a fault.
    Error = 7,
}
/// One port in a USB 2 or USB 3 root hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// Global index used by the attach/detach sysfs ABI.
    pub number: u32,
    /// Whether the port is in the SuperSpeed hub.
    pub superspeed: bool,
    /// Kernel lifecycle state.
    pub state: State,
    /// Remote device identity, meaningful while Used.
    pub device: u32,
}
/// Validate complete rows, reject duplicates and unknown lifecycle values.
pub fn parse(text: &str) -> Result<Vec<Port>> {
    if text.len() > MAX_STATUS_BYTES {
        return Err(Error::Exhausted);
    }
    let mut lines = text.lines();
    if lines
        .next()
        .map(|s| s.split_whitespace().collect::<Vec<_>>())
        != Some(vec![
            "hub",
            "port",
            "sta",
            "spd",
            "dev",
            "sockfd",
            "local_busid",
        ])
    {
        return Err(Error::Invalid);
    }
    let mut ports = Vec::new();
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != FIELDS || ports.len() == MAX_PORTS {
            return Err(Error::Invalid);
        }
        let number = fields[1].parse().map_err(|_| Error::Invalid)?;
        if ports.iter().any(|p: &Port| p.number == number) {
            return Err(Error::Invalid);
        }
        let state = match fields[2].parse::<u8>().map_err(|_| Error::Invalid)? {
            value if value == State::Empty as u8 => State::Empty,
            value if value == State::Enumerating as u8 => State::Enumerating,
            value if value == State::Used as u8 => State::Used,
            value if value == State::Error as u8 => State::Error,
            _ => return Err(Error::Invalid),
        };
        let superspeed = match fields[0] {
            "hs" => false,
            "ss" => true,
            _ => return Err(Error::Invalid),
        };
        let device = u32::from_str_radix(fields[4], 16).map_err(|_| Error::Invalid)?;
        fields[3].parse::<u32>().map_err(|_| Error::Invalid)?;
        fields[5].parse::<u32>().map_err(|_| Error::Invalid)?;
        ports.push(Port {
            number,
            superspeed,
            state,
            device,
        });
    }
    if ports.is_empty() {
        return Err(Error::Unavailable);
    }
    Ok(ports)
}
/// Match a free port to the negotiated speed; never attach USB 3 to a USB 2 hub.
pub fn available(ports: &[Port], speed: Speed) -> impl Iterator<Item = &Port> {
    ports
        .iter()
        .filter(move |p| p.state == State::Empty && p.superspeed == speed.superspeed())
}

#[cfg(test)]
mod tests {
    use super::*;
    const STATUS: &str = "hub port sta spd dev sockfd local_busid\nhs 0000 004 000 00000000 000000 0-0\nhs 0001 006 003 00010002 000010 3-1\nss 0008 004 000 00000000 000000 0-0\n";
    #[test]
    fn selects_free_port_in_correct_hub() {
        let ports = parse(STATUS).unwrap();
        assert_eq!(
            available(&ports, Speed::Full)
                .map(|p| p.number)
                .collect::<Vec<_>>(),
            [0]
        );
        assert_eq!(
            available(&ports, Speed::Super)
                .map(|p| p.number)
                .collect::<Vec<_>>(),
            [8]
        );
        assert_eq!(ports[1].device, 0x10002);
    }
    #[test]
    fn rejects_unknown_abi_truncated_rows_and_duplicates() {
        assert!(parse(&STATUS.replace("004", "099")).is_err());
        assert!(parse(&STATUS.replace("ss 0008", "ss 0000")).is_err());
        assert!(parse(&STATUS.replace("000000 0-0", "0-0")).is_err());
        assert!(parse("port state\n0 4\n").is_err());
    }
}
