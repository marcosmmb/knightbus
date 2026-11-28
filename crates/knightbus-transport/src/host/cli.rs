use knightbus_core::*;

/// Shared local management commands for native runners. No USB payload enters IPC.
pub fn command(args: &[String]) -> Option<std::result::Result<(), Box<dyn std::error::Error>>> {
    if args.first().is_none_or(|s| s != "manage") {
        return None;
    }
    Some((|| {
        let [_, path, operation, rest @ ..] = args else {
            return Err("usage: manage SOCKET list|permissions DEVICE_ID GENERATION|grant DEVICE_ID GENERATION PEER|deny DEVICE_ID GENERATION PEER|shutdown".into());
        };
        let command = match (operation.as_str(), rest) {
            ("version", []) => Command::Version,
            ("list", []) => Command::List,
            ("shutdown", []) => Command::Shutdown,
            ("permissions", [id, generation]) => Command::Permissions(key(id, generation)?),
            ("grant" | "deny", [id, generation, peer]) => Command::Authorize {
                device: key(id, generation)?,
                peer: crate::security::parse_fingerprint(peer)?,
                allow: operation == "grant",
            },
            _ => return Err("invalid management command".into()),
        };
        let mut client = knightbus_ipc::local::Client::connect(std::path::Path::new(path))?;
        println!("{:?}", client.call(command, u64::MAX)?);
        Ok(())
    })())
}

fn key(id: &str, generation: &str) -> std::result::Result<DeviceKey, Box<dyn std::error::Error>> {
    if id.starts_with('+') || id.starts_with("0x+") {
        return Err("invalid device ID".into());
    }
    let id = if let Some(hex) = id.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)?
    } else {
        id.parse()?
    };
    Ok(DeviceKey {
        id: DeviceId(id),
        generation: generation.parse()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_device_ids_are_decimal_unless_explicitly_hexadecimal() {
        for (input, expected) in [("10", 10), ("010", 10), ("0x10", 16), ("0xFF", 255)] {
            assert_eq!(
                key(input, "10").unwrap(),
                DeviceKey {
                    id: DeviceId(expected),
                    generation: 10,
                }
            );
        }
        assert_eq!(
            key(&u64::MAX.to_string(), "1").unwrap().id,
            DeviceId(u64::MAX)
        );
        for invalid in [
            "",
            "ff",
            "0x",
            "0x0x10",
            "-1",
            "+1",
            "0x+1",
            "18446744073709551616",
        ] {
            assert!(key(invalid, "1").is_err(), "{invalid}");
        }
    }
}
