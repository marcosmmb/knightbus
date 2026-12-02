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

/// JSON-only additive presentation; binary host replies retain their strict v1 shape.
pub fn host_reply(reply: host::Reply) -> Result<Value> {
    let error = match &reply {
        host::Reply::PairingProgress(host::PairingProgress::Failed { error }) => Some(*error),
        _ => None,
    };
    let mut value = serde_json::to_value(reply).map_err(|_| Error::Internal)?;
    if let Some(error) = error {
        value["value"]["error_code"] = json!(error as u16);
    }
    Ok(value)
}

/// Encode a successful result. Stable numeric errors travel through the C return
/// value; no borrowed strings or private key material are exposed.
pub fn reply(reply: Reply) -> Result<Vec<u8>> {
    let value = match reply {
        Reply::Done => json!({"done":true}),
        Reply::Version(version) => json!({"buildVersion":version}),
        Reply::Host(value) => json!({"host":host_reply(value)?}),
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
            "speed":d.wire.speed,
            "device": {"vendor":d.wire.vendor_id,"product":d.wire.product_id,
                "revision":d.wire.device_bcd,"class":d.wire.class,
                "subclass":d.wire.subclass,"protocol":d.wire.protocol,
                "configuration":d.wire.configuration},
            "configurations":d.configurations.iter().map(|c| json!({
                "value":c.value,"interfaces":c.interfaces.iter().map(|i| json!({
                    "number":i.number,"alternate":i.alternate,"class":i.class.class,
                    "subclass":i.class.subclass,"protocol":i.class.protocol,
                    "endpoints":i.endpoints.iter().map(|e| json!({
                        "address":e.address,"kind":match e.kind {
                            TransferKind::Control=>"control",TransferKind::Bulk=>"bulk",
                            TransferKind::Interrupt=>"interrupt",TransferKind::Isochronous=>"isochronous"
                        },"max_packet_size":e.max_packet_size,"service_bytes":e.service_bytes,
                        "interval":e.interval,"allowed_flags":e.allowed_flags
                    })).collect::<Vec<_>>()
                })).collect::<Vec<_>>()
            })).collect::<Vec<_>>()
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
    fn pairing_errors_keep_v1_strings_and_expose_numeric_codes() {
        for (error, name) in [
            (Error::Invalid, "Invalid"),
            (Error::State, "State"),
            (Error::Unsupported, "Unsupported"),
            (Error::Unavailable, "Unavailable"),
            (Error::Denied, "Denied"),
            (Error::NotFound, "NotFound"),
            (Error::Version, "Version"),
            (Error::Deadline, "Deadline"),
            (Error::Cancelled, "Cancelled"),
            (Error::Exhausted, "Exhausted"),
            (Error::Internal, "Internal"),
            (Error::Cleanup, "Cleanup"),
        ] {
            let progress = host::PairingProgress::Failed { error };
            let legacy = json!({"state":"failed","error":name});
            assert_eq!(serde_json::to_value(&progress).unwrap(), legacy);
            assert_eq!(
                serde_json::from_value::<host::PairingProgress>(legacy).unwrap(),
                progress
            );
            let value = host_reply(host::Reply::PairingProgress(progress)).unwrap();
            assert_eq!(value["value"]["error"], name);
            assert_eq!(value["value"]["error_code"], error as u16);
        }
    }

    #[test]
    fn inspection_exposes_structured_alternates_and_endpoint_capabilities() {
        let descriptor = [18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1];
        let config = vec![
            9, 2, 32, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 0xff, 0, 0, 0, 7, 5, 0x81, 2, 64, 0, 0,
            7, 5, 2, 2, 64, 0, 0,
        ];
        let device = descriptors::device(
            DeviceKey {
                id: DeviceId(u64::MAX),
                generation: 1,
            },
            descriptors::Address {
                path: b"test",
                bus: 1,
                device: 1,
            },
            2,
            &descriptor,
            &[config],
            1,
        )
        .unwrap();
        let value: Value =
            serde_json::from_slice(&reply(Reply::Inspection(Box::new(device))).unwrap()).unwrap();
        assert_eq!(value["key"]["id"], u64::MAX.to_string());
        assert_eq!(value["device"]["vendor"], 0x1209);
        assert_eq!(value["device"]["configuration"], 1);
        let interface = &value["configurations"][0]["interfaces"][0];
        assert_eq!(interface["alternate"], 0);
        assert_eq!(interface["class"], 0xff);
        assert_eq!(interface["endpoints"][0]["kind"], "bulk");
        assert_eq!(interface["endpoints"][0]["address"], 0x81);
        assert_eq!(interface["endpoints"][0]["max_packet_size"], 64);
        assert_eq!(interface["endpoints"][1]["address"], 2);
        assert!(value["text"].is_string());
    }

    #[test]
    fn json_and_binary_limits_are_independent_and_explicit() {
        let bytes = serde_json::to_vec(&json!({"kind":"host","value":{
            "operation":"pair","certificate":"a".repeat(crate::ipc::MAX_FRAME),
            "fingerprint":"b".repeat(PEER_ID_BYTES * 2)
        }}))
        .unwrap();
        assert!(bytes.len() < MAX_BYTES);
        let command = command(&bytes).unwrap();
        assert_eq!(
            crate::ipc::encode_request(&crate::core::Request {
                version: CONTROL_VERSION,
                id: 1,
                deadline: u64::MAX,
                command
            }),
            Err(Error::Exhausted)
        );
        assert_eq!(
            reply(Reply::Version("a".repeat(MAX_BYTES))),
            Err(Error::Exhausted)
        );
    }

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
