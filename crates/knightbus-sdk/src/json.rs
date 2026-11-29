//! JSON presentation for native and web application adapters. This is a codec
//! over the shared control contract, never a second transport or policy engine.
use crate::core::*;
use serde::Deserialize;
use serde_json::{Value, json};

/// Version negotiated independently from the binary control schema and C ABI.
pub const VERSION: u32 = 1;
/// Bound JSON expansion of descriptor metadata as well as incoming commands.
pub const MAX_BYTES: usize = 256 * 1024;
const MAX_ARGUMENTS: usize = 6;
const MAX_ARGUMENT_BYTES: usize = 256;

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Request {
    Host(host::Request),
    Control(Vec<String>),
}

/// Decode one bounded UTF-8 command; integers are decimal strings, never floats.
pub fn command(bytes: &[u8]) -> Result<Command> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err(Error::Invalid);
    }
    match serde_json::from_slice(bytes).map_err(|_| Error::Invalid)? {
        Request::Host(request) => Ok(Command::Host(request)),
        Request::Control(args) => {
            if args.len() > MAX_ARGUMENTS || args.iter().any(|a| a.len() > MAX_ARGUMENT_BYTES) {
                return Err(Error::Invalid);
            }
            crate::cli::command(&args)
        }
    }
}
fn key(key: DeviceKey) -> Value {
    json!({"id":key.id.0.to_string(),"generation":key.generation.to_string()})
}
fn session(id: SessionId) -> Value {
    json!({"epoch":id.epoch.to_string(),"serial":id.serial.to_string()})
}
fn fingerprint(peer: PeerId) -> String {
    crate::service::hex(&peer.0)
}

/// Encode a successful result. Stable numeric errors travel through the C return
/// value; no borrowed strings or private key material are exposed.
pub fn reply(reply: Reply) -> Result<Vec<u8>> {
    let value = match reply {
        Reply::Done => json!({"done":true}),
        Reply::Version(version) => json!({"buildVersion":version}),
        Reply::Host(value) => json!({"host":value}),
        Reply::Info {
            version,
            epoch,
            now,
        } => json!({"version":version,"epoch":epoch.to_string(),"now":now.to_string()}),
        Reply::Devices(devices) => json!({"devices": devices.into_iter().map(|d| json!({
            "key":key(d.key),"name":d.name,"busy":d.busy,"shared":d.shared,
            "vendor":d.vendor,"product":d.product,"speed":d.speed,"class":d.class
        })).collect::<Vec<_>>()}),
        Reply::Peers(peers) => {
            json!({"peers":peers.into_iter().map(fingerprint).collect::<Vec<_>>()})
        }
        Reply::Sessions(ids) => {
            json!({"sessions":ids.into_iter().map(session).collect::<Vec<_>>()})
        }
        Reply::Session(s) => json!({"session":{
            "id":session(s.id),"peer":fingerprint(s.peer),
            "state":match s.state { SessionState::Acquiring=>"acquiring",SessionState::Active=>"active",SessionState::Draining=>"draining",SessionState::Quarantined=>"quarantined",SessionState::Closed=>"closed" },
            "error":s.error.map(|e| e as u16),"devices":s.devices.into_iter().map(key).collect::<Vec<_>>()
        }}),
        Reply::Inspection(d) => json!({
            "key":key(d.key),"text":crate::cli::format_reply(&Reply::Inspection(d.clone())),
            "storage":d.configurations.iter().flat_map(|c| &c.interfaces).any(|i| i.class.class == topology::CLASS_MASS_STORAGE),
            "speed":d.wire.speed
        }),
        Reply::Subscription(id) => json!({"subscription":id.to_string()}),
        Reply::Event(event) => json!({"event":event.map(|e| json!({
            "sequence":e.sequence.to_string(),"kind":match e.kind { EventKind::Inventory=>"inventory",EventKind::Session=>"session",EventKind::Resync=>"resync" },
            "session":e.session.map(session)
        }))}),
    };
    let bytes = serde_json::to_vec(&value).map_err(|_| Error::Internal)?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::Exhausted);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_ambiguous_input_and_preserves_large_identifiers() {
        for invalid in [
            br#"{"kind":"control","value":["list"],"extra":1}"#.as_slice(),
            br#"{"kind":"control","value":["poll",42]}"#,
            br#"{"kind":"control","value":["list"]}{}"#,
        ] {
            assert_eq!(command(invalid), Err(Error::Invalid));
        }
        let bytes = reply(Reply::Sessions(vec![SessionId {
            epoch: u64::MAX,
            serial: u64::MAX,
        }]))
        .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["sessions"][0]["epoch"], u64::MAX.to_string());
    }
}
