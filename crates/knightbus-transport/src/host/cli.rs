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
        let key = |id: &str,
                   generation: &str|
         -> std::result::Result<DeviceKey, Box<dyn std::error::Error>> {
            Ok(DeviceKey {
                id: DeviceId(u64::from_str_radix(id.trim_start_matches("0x"), 16)?),
                generation: generation.parse()?,
            })
        };
        let command = match (operation.as_str(), rest) {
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
