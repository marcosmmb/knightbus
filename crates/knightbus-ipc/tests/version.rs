//! Product versions are an optional metadata extension, not a schema version.
use knightbus_core::{CONTROL_VERSION, Command, Reply, Request, Response, VERSION};

#[test]
fn product_version_roundtrips_without_changing_info_negotiation() {
    let request = Request {
        version: CONTROL_VERSION,
        id: 1,
        deadline: u64::MAX,
        command: Command::Version,
    };
    assert_eq!(
        knightbus_ipc::decode_request(&knightbus_ipc::encode_request(&request).unwrap()).unwrap(),
        request
    );
    let response = Response {
        id: 1,
        result: Ok(Reply::Version(VERSION.into())),
    };
    assert_eq!(
        knightbus_ipc::decode_response(&knightbus_ipc::encode_response(&response).unwrap())
            .unwrap(),
        response
    );
    for invalid in ["".to_owned(), "x".repeat(65), "0.1.0\nforged".to_owned()] {
        assert!(
            knightbus_ipc::encode_response(&Response {
                id: 1,
                result: Ok(Reply::Version(invalid))
            })
            .is_err()
        );
    }
}
