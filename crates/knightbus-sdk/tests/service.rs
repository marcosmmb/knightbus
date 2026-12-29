//! Host setup consent, authority, wire bounds and independent service lifetime.
use knightbus_sdk::core::host::{Reply as SetupReply, Request as Setup};
use knightbus_sdk::{Client, core::*, ipc, service::Service};
use std::{path::PathBuf, sync::Arc};
const ADMIN: Caller = Caller {
    peer: PeerId([0; PEER_ID_BYTES]),
    administrator: true,
};
const REMOTE: Caller = Caller {
    administrator: false,
    ..ADMIN
};
const TIMEOUT_MS: u64 = 5000;
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "kb-service-{}-{}",
            std::process::id(),
            knightbus_transport::security::epoch().unwrap()
        ));
        ipc::private::Directory::open(&p).unwrap();
        Self(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn setup_is_local_only_pairing_is_explicit_and_deadlines_precede_mutation() {
    let root = Fixture::new();
    let service = Service::open_with_protection(
        &root.0.join("identity"),
        knightbus_sdk::service::IdentityProtection::OwnerOnly,
    )
    .unwrap();
    let status = Command::Host(Setup::Status);
    assert_eq!(
        service.execute(REMOTE, status.clone(), u64::MAX),
        Err(Error::Denied)
    );
    let peer = knightbus_transport::security::Identity::generate().unwrap();
    let pair = Command::Host(Setup::Pair {
        certificate: knightbus_sdk::service::hex(peer.certificate()),
        fingerprint: knightbus_transport::security::display_fingerprint(peer.peer()),
    });
    assert_eq!(
        service.execute(ADMIN, pair.clone(), 0),
        Err(Error::Deadline)
    );
    assert_eq!(
        service.execute(REMOTE, pair.clone(), u64::MAX),
        Err(Error::Denied)
    );
    assert_eq!(service.execute(ADMIN, pair, u64::MAX), Ok(Reply::Done));
    let Reply::Host(SetupReply::Status(s)) =
        service.execute(ADMIN, status.clone(), u64::MAX).unwrap()
    else {
        panic!()
    };
    assert_eq!(s.peers.len(), 1);
    assert_eq!(s.role, host::Role::Idle);
    assert_eq!(s.discovery, cfg!(feature = "mdns"));
    // Direct exporters check permissions at capture, without an inherited broker.
    assert_eq!(
        s.capture_ready,
        s.exporter && knightbus_platform::broker_exporter().is_none()
    );
    assert_eq!(
        service.execute(ADMIN, Command::List, u64::MAX),
        Ok(Reply::Devices(vec![]))
    );
    service
        .execute(
            ADMIN,
            Command::Host(Setup::Revoke {
                fingerprint: s.peers[0].clone(),
            }),
            u64::MAX,
        )
        .unwrap();
    let Reply::Host(SetupReply::Status(s)) = service.execute(ADMIN, status, u64::MAX).unwrap()
    else {
        panic!()
    };
    assert!(s.peers.is_empty());
}
#[test]
fn identity_and_pairing_survive_ui_and_service_restart_without_auto_attach() {
    let root = Fixture::new();
    let identity = root.0.join("identity");
    #[cfg(unix)]
    let endpoint = root.0.join("socket");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\kb-service-test-{}",
        knightbus_transport::security::epoch().unwrap()
    ));
    let mut fingerprint = None;
    for _ in 0..2 {
        let listener = ipc::local::Listener::bind(&endpoint).unwrap();
        let host = Arc::new(
            Service::open_with_protection(
                &identity,
                knightbus_sdk::service::IdentityProtection::OwnerOnly,
            )
            .unwrap(),
        );
        let runner = host.clone();
        let worker = std::thread::spawn(move || runner.serve(&listener));
        for _ in 0..2 {
            let mut client = Client::connect(&endpoint).unwrap();
            let Reply::Host(SetupReply::Status(s)) = client
                .request(Command::Host(Setup::Status), TIMEOUT_MS)
                .unwrap()
            else {
                panic!()
            };
            if let Some(expected) = &fingerprint {
                assert_eq!(&s.fingerprint, expected);
            } else {
                fingerprint = Some(s.fingerprint);
            }
            assert_eq!(s.role, host::Role::Idle);
            assert_eq!(s.discovery, cfg!(feature = "mdns"));
            assert_eq!(
                client.request(Command::Sessions, TIMEOUT_MS),
                Ok(Reply::Sessions(vec![]))
            );
        }
        host.shutdown();
        worker.join().unwrap().unwrap();
    }
}
#[test]
fn host_schema_roundtrips_and_rejects_oversize_and_unknown_fields() {
    let request = Request {
        version: CONTROL_VERSION,
        id: 1,
        deadline: u64::MAX,
        command: Command::Host(Setup::Inspect {
            registry: u64::MAX.to_string(),
        }),
    };
    let encoded = ipc::encode_request(&request).unwrap();
    assert_eq!(ipc::decode_request(&encoded).unwrap(), request);
    for cut in 0..encoded.len() {
        assert!(ipc::decode_request(&encoded[..cut]).is_err());
    }
    let oversized = Request {
        command: Command::Host(Setup::Pair {
            certificate: "f".repeat(ipc::MAX_FRAME),
            fingerprint: String::new(),
        }),
        ..request
    };
    assert_eq!(ipc::encode_request(&oversized), Err(Error::Exhausted));
    let mut unknown = encoded[..encoded.len() - 1].to_vec();
    unknown.extend_from_slice(b",\"administrator\":true}");
    const LENGTH_BYTES: usize = size_of::<u32>();
    let length = (unknown.len() - LENGTH_BYTES) as u32;
    unknown[..LENGTH_BYTES].copy_from_slice(&length.to_le_bytes());
    assert_eq!(ipc::decode_request(&unknown), Err(Error::Invalid));
    let mut corrupted = encoded;
    *corrupted.last_mut().unwrap() = b'x';
    assert_eq!(ipc::decode_request(&corrupted), Err(Error::Invalid));
}

#[cfg(target_os = "macos")]
#[test]
fn installed_service_authenticates_the_authorized_worker_account() {
    let root = Fixture::new();
    let endpoint = root.0.join("socket");
    // Normal tests run unprivileged. Root-only integration is kept in the lab.
    match ipc::local::Listener::bind_for_user(&endpoint, 0) {
        Err(Error::Denied) => {}
        Ok(_) => return, // This account already is root; it cannot impersonate itself.
        Err(error) => panic!("Unexpected endpoint failure: {error}"),
    }
    let listener = ipc::local::Listener::bind(&endpoint).unwrap();
    let service = Arc::new(
        Service::open_with_protection(
            &root.0.join("identity"),
            knightbus_sdk::service::IdentityProtection::OwnerOnly,
        )
        .unwrap(),
    );
    let serving = service.clone();
    let worker = std::thread::spawn(move || {
        serving.serve(&listener).unwrap();
    });
    let mut client = Client::connect_system(&endpoint).unwrap();
    assert!(matches!(
        client.call(Command::Host(Setup::Status), TIMEOUT_MS),
        Ok(Reply::Host(SetupReply::Status(_)))
    ));
    service.shutdown();
    worker.join().unwrap();
}

#[test]
fn host_frames_fit_the_existing_credential_and_pairing_limits() {
    use knightbus_transport::security::{MAX_CREDENTIAL_BYTES, MAX_PEERS};
    const HEX_DIGITS_PER_BYTE: usize = 2;
    let certificate = "f".repeat(MAX_CREDENTIAL_BYTES * HEX_DIGITS_PER_BYTE);
    let fingerprint = "a".repeat(PEER_ID_BYTES * HEX_DIGITS_PER_BYTE);
    let request = Request {
        version: CONTROL_VERSION,
        id: 1,
        deadline: u64::MAX,
        command: Command::Host(Setup::Pair {
            certificate: certificate.clone(),
            fingerprint: fingerprint.clone(),
        }),
    };
    assert_eq!(
        ipc::decode_request(&ipc::encode_request(&request).unwrap()).unwrap(),
        request
    );
    let response = Response {
        id: 1,
        result: Ok(Reply::Host(SetupReply::Status(host::Status {
            fingerprint: fingerprint.clone(),
            certificate,
            peers: vec![fingerprint; MAX_PEERS],
            exporter: false,
            importer: false,
            discovery: false,
            pin_pairing: true,
            grant_leases: true,
            process_id: 1,
            capture_ready: false,
            storage_consent_ready: false,
            driver: None,
            role: host::Role::Idle,
            selection: String::new(),
            guidance: String::new(),
        }))),
    };
    assert_eq!(
        ipc::decode_response(&ipc::encode_response(&response).unwrap()).unwrap(),
        response
    );
}

#[test]
fn physical_names_fit_the_host_frame_at_inventory_capacity() {
    let device = host::Physical {
        id: u64::MAX.to_string(),
        registry: u64::MAX.to_string(),
        vendor: u16::MAX,
        product: u16::MAX,
        name: Some("\\".repeat(host::MAX_DEVICE_NAME_BYTES)),
    };
    let response = Response {
        id: 1,
        result: Ok(Reply::Host(SetupReply::Physical(
            vec![device; host::MAX_PHYSICAL_DEVICES],
        ))),
    };
    let encoded = ipc::encode_response(&response).unwrap();
    assert_eq!(ipc::decode_response(&encoded).unwrap(), response);
}

#[test]
fn discovery_administration_never_pairs_or_selects_a_backend() {
    let root = Fixture::new();
    let service = Service::open_with_protection(
        &root.0.join("identity"),
        knightbus_sdk::service::IdentityProtection::OwnerOnly,
    )
    .unwrap();
    let disable = Command::Host(Setup::Advertise {
        enabled: false,
        name: String::new(),
        usb: String::new(),
        control: String::new(),
    });
    assert_eq!(
        service.execute(REMOTE, disable.clone(), u64::MAX),
        Err(Error::Denied)
    );
    assert_eq!(
        service.execute(ADMIN, disable.clone(), 0),
        Err(Error::Deadline)
    );
    let expected = if cfg!(feature = "mdns") {
        Ok(Reply::Done)
    } else {
        Err(Error::Unsupported)
    };
    assert_eq!(service.execute(ADMIN, disable, u64::MAX), expected);
    let invalid = Command::Host(Setup::Advertise {
        enabled: true,
        name: "Hagrid".into(),
        usb: "0.0.0.0:3337".into(),
        control: "0.0.0.0:3338".into(),
    });
    let expected = if cfg!(feature = "mdns") {
        Error::Invalid
    } else {
        Error::Unsupported
    };
    assert_eq!(service.execute(ADMIN, invalid, u64::MAX), Err(expected));
    let Reply::Host(SetupReply::Status(status)) = service
        .execute(ADMIN, Command::Host(Setup::Status), u64::MAX)
        .unwrap()
    else {
        panic!()
    };
    assert!(status.peers.is_empty());
    assert_eq!(status.role, host::Role::Idle);
}
#[test]
fn nearby_computers_fit_the_control_frame_at_capacity() {
    let computer = host::NearbyComputer {
        name: "\\".repeat(host::MAX_COMPUTER_NAME_BYTES),
        fingerprint: "a".repeat(PEER_ID_BYTES * 2),
        usb: "192.168.1.20:3337".into(),
        control: "192.168.1.20:3338".into(),
        pairing_port: None,
    };
    let response = Response {
        id: 1,
        result: Ok(Reply::Host(SetupReply::Nearby(
            vec![computer; host::MAX_NEARBY_COMPUTERS],
        ))),
    };
    let encoded = ipc::encode_response(&response).unwrap();
    assert_eq!(ipc::decode_response(&encoded).unwrap(), response);
}

#[test]
fn pin_pairing_is_local_only_cancelable_and_never_selects_a_usb_role() {
    let root = Fixture::new();
    let service = Service::open_with_protection(
        &root.0.join("identity"),
        knightbus_sdk::service::IdentityProtection::OwnerOnly,
    )
    .unwrap();
    let request = Setup::PairingStart {
        name: "Host".into(),
        usb: "127.0.0.1:3337".into(),
        control: "127.0.0.1:3338".into(),
    };
    for request in [request.clone(), Setup::PairingStatus, Setup::PairingCancel] {
        assert_eq!(
            service.execute(REMOTE, Command::Host(request), u64::MAX),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        service.execute(ADMIN, Command::Host(request.clone()), 0),
        Err(Error::Deadline)
    );
    let Reply::Host(SetupReply::PairingOffer(offer)) = service
        .execute(ADMIN, Command::Host(request), u64::MAX)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(offer.pin.0.len(), host::PAIRING_PIN_DIGITS);
    assert!(!format!("{offer:?}").contains(&offer.pin.0));
    service
        .execute(ADMIN, Command::Host(Setup::PairingCancel), u64::MAX)
        .unwrap();
    assert!(std::net::TcpStream::connect(&offer.address).is_err());
    let Reply::Host(SetupReply::Status(status)) = service
        .execute(ADMIN, Command::Host(Setup::Status), u64::MAX)
        .unwrap()
    else {
        panic!()
    };
    assert!(status.peers.is_empty());
    assert_eq!(status.role, host::Role::Idle);
    assert!(status.pin_pairing);
}

#[test]
fn sdk_paces_bursts_and_expired_deadlines_never_reach_the_service() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(unix)]
    let root = Fixture::new();
    #[cfg(unix)]
    let endpoint = root.0.join("socket");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\kb-pacing-{}",
        knightbus_transport::security::epoch().unwrap()
    ));
    let listener = ipc::local::Listener::bind(&endpoint).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let worker = std::thread::spawn(move || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let connection = loop {
            if let Some(connection) = listener.accept().unwrap() {
                break connection;
            }
            assert!(std::time::Instant::now() < end);
        };
        let _ = connection.serve(
            &ipc::local::Cancellation::default(),
            |_, command, _| match command {
                Command::Info => Ok(Reply::Info {
                    version: CONTROL_VERSION,
                    epoch: 1,
                    now: 0,
                }),
                Command::List => {
                    seen.fetch_add(1, Ordering::Relaxed);
                    Ok(Reply::Devices(vec![]))
                }
                _ => Err(Error::Invalid),
            },
        );
    });
    let mut client = Client::connect(&endpoint).unwrap();
    assert_eq!(client.request(Command::List, 0), Err(Error::Deadline));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    // More than a complete daemon rate window, with no application sleeps.
    for _ in 0..40 {
        assert_eq!(
            client.request(Command::List, TIMEOUT_MS),
            Ok(Reply::Devices(vec![]))
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 40);
    drop(client);
    worker.join().unwrap();
}

#[test]
fn stalled_response_respects_sdk_budget_and_poisoned_stream_is_not_reused() {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };
    const BUDGET_MS: u64 = 200;
    const UPPER_BOUND: Duration = Duration::from_secs(1);
    const WORKER_TIMEOUT: Duration = Duration::from_secs(3);
    #[cfg(unix)]
    let root = Fixture::new();
    #[cfg(unix)]
    let endpoint = root.0.join("socket");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\kb-deadline-{}",
        knightbus_transport::security::epoch().unwrap()
    ));
    let listener = ipc::local::Listener::bind(&endpoint).unwrap();
    let (release, wait) = mpsc::channel();
    let (entered, seen) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let end = Instant::now() + WORKER_TIMEOUT;
        let connection = loop {
            if let Some(connection) = listener.accept().unwrap() {
                break connection;
            }
            assert!(Instant::now() < end);
        };
        let _ = connection.serve(
            &ipc::local::Cancellation::default(),
            |_, command, _| match command {
                Command::Info => Ok(Reply::Info {
                    version: CONTROL_VERSION,
                    epoch: 1,
                    now: 0,
                }),
                Command::List => {
                    entered.send(()).unwrap();
                    wait.recv_timeout(WORKER_TIMEOUT).unwrap();
                    Ok(Reply::Devices(vec![]))
                }
                _ => panic!("unexpected request"),
            },
        );
    });
    let mut client = Client::connect(&endpoint).unwrap();
    let started = Instant::now();
    let result = client.request(Command::List, BUDGET_MS);
    let elapsed = started.elapsed();
    release.send(()).unwrap();
    assert_eq!(result, Err(Error::Deadline));
    assert!(elapsed < UPPER_BOUND, "request took {elapsed:?}");
    seen.recv_timeout(WORKER_TIMEOUT).unwrap();
    assert_eq!(client.request(Command::List, BUDGET_MS), Err(Error::State));
    drop(client);
    worker.join().unwrap();
}

#[test]
fn activity_cleanup_reconnects_after_a_committed_mutation_loses_its_reply() {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    const OWNER: u64 = 456;
    const WAIT: Duration = Duration::from_millis(TIMEOUT_MS);
    #[cfg(unix)]
    let root = Fixture::new();
    #[cfg(unix)]
    let endpoint = root.0.join("socket");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\kb-reconnect-{}",
        knightbus_transport::security::epoch().unwrap()
    ));
    let listener = ipc::local::Listener::bind(&endpoint).unwrap();
    let ownership = Arc::new(Mutex::new(None));
    let shared = ownership.clone();
    let worker = std::thread::spawn(move || {
        std::thread::scope(|scope| {
            for index in 0..2 {
                let end = Instant::now() + WAIT;
                let connection = loop {
                    if let Some(c) = listener.accept().unwrap() {
                        break c;
                    }
                    assert!(Instant::now() < end);
                };
                let shared = shared.clone();
                scope.spawn(move || {
                    let cancel = ipc::local::Cancellation::default();
                    let _ = connection.serve(&cancel, |_, command, _| {
                        match command {
                            Command::Info => Ok(Reply::Info {
                                version: CONTROL_VERSION,
                                epoch: index + 1,
                                now: 0,
                            }),
                            Command::Host(Setup::LeaseImport { token, .. }) => {
                                assert_eq!(index, 0, "setup must never be replayed");
                                *shared.lock().unwrap() = Some(token);
                                // Close after committing and before writing the reply.
                                // A short client timeout could expire before commit on CI.
                                cancel.cancel();
                                Ok(Reply::Done)
                            }
                            Command::Host(Setup::ReleaseImport { token }) => {
                                assert_eq!(index, 1);
                                let mut owner = shared.lock().unwrap();
                                if owner.as_ref() != Some(&token) {
                                    return Err(Error::Denied);
                                }
                                *owner = None;
                                Ok(Reply::Done)
                            }
                            _ => panic!("unexpected command"),
                        }
                    });
                });
            }
        });
    });
    let mut client = Client::connect(&endpoint).unwrap();
    assert_eq!(
        client.request(
            Command::Host(Setup::LeaseImport {
                fingerprint: "00".repeat(PEER_ID_BYTES),
                usb: "127.0.0.1:3337".into(),
                control: "127.0.0.1:3338".into(),
                token: OWNER.to_string(),
                ttl_ms: MAX_GRANT_LEASE_MS,
            }),
            TIMEOUT_MS
        ),
        Err(Error::Unavailable)
    );
    assert_eq!(*ownership.lock().unwrap(), Some(OWNER.to_string()));
    // Force the poisoned stream to be dropped when replacement negotiation
    // succeeds. The mutation must not be replayed on that new connection.
    assert_eq!(
        client.release_activity(
            Command::Host(Setup::ReleaseImport {
                token: (OWNER + 1).to_string()
            }),
            TIMEOUT_MS
        ),
        Err(Error::Denied)
    );
    assert_eq!(*ownership.lock().unwrap(), Some(OWNER.to_string()));
    assert_eq!(
        client.release_activity(
            Command::Host(Setup::ReleaseImport {
                token: OWNER.to_string()
            }),
            TIMEOUT_MS
        ),
        Ok(Reply::Done)
    );
    assert!(ownership.lock().unwrap().is_none());
    drop(client);
    worker.join().unwrap();
}

#[test]
fn candidate_check_authenticates_both_endpoints_without_selecting_a_role() {
    use knightbus_transport::{
        Mono,
        host::Host,
        security::{Identity, Peers, Store, display_fingerprint},
    };
    use std::net::TcpListener;
    let root = Fixture::new();
    let state = root.0.join("candidate");
    let service = Service::open_with_protection(
        &state,
        knightbus_sdk::service::IdentityProtection::OwnerOnly,
    )
    .unwrap();
    let client = Store::open(&state).unwrap().identity().unwrap();
    let identities = [Identity::generate().unwrap(), Identity::generate().unwrap()];
    let mut hosts = Vec::new();
    let mut addresses = Vec::new();
    let mut listeners = Vec::new();
    for identity in identities {
        service
            .execute(
                ADMIN,
                Command::Host(Setup::Pair {
                    certificate: knightbus_sdk::service::hex(identity.certificate()),
                    fingerprint: display_fingerprint(identity.peer()),
                }),
                u64::MAX,
            )
            .unwrap();
        let mut peers = Peers::default();
        peers
            .pair(client.certificate().to_vec(), client.peer())
            .unwrap();
        let engine = Engine::new(Mono::default(), Config::default(), 1, |_| {
            Ok(knightbus_core::exporter::Group::default())
        })
        .unwrap();
        let usb = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        addresses.push((
            display_fingerprint(identity.peer()),
            usb.local_addr().unwrap().to_string(),
            control.local_addr().unwrap().to_string(),
        ));
        listeners.push((usb, control));
        hosts.push(Host::new(engine, identity, peers));
    }
    std::thread::scope(|scope| {
        let workers: Vec<_> = hosts
            .iter()
            .zip(listeners)
            .map(|(host, (usb, control))| scope.spawn(move || host.run(usb, control, None, None)))
            .collect();
        let check = |usb: usize, control: usize| {
            Command::Host(Setup::CheckImport {
                fingerprint: addresses[0].0.clone(),
                usb: addresses[usb].1.clone(),
                control: addresses[control].2.clone(),
            })
        };
        let execute = |caller, command| {
            let Reply::Info { now, .. } = service.execute(ADMIN, Command::Info, u64::MAX)? else {
                return Err(Error::State);
            };
            service.execute(caller, command, now + TIMEOUT_MS)
        };
        // Even another enrolled peer is not the requested identity.
        let wrong_control = execute(ADMIN, check(0, 1));
        let wrong_usb = execute(ADMIN, check(1, 0));
        // The failed USB check already opened host 0's control link. Local
        // disconnect does not synchronously retire its server-side admission slot.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(TIMEOUT_MS);
        const AUDIT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1);
        let retired = loop {
            if hosts[0].audit().is_some_and(|event| {
                event.kind == knightbus_transport::host::AuditKind::Disconnected
            }) {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(AUDIT_POLL_INTERVAL);
        };
        let correct = if retired {
            execute(ADMIN, check(0, 0))
        } else {
            Err(Error::Deadline)
        };
        for host in &hosts {
            host.shutdown();
        }
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
        assert!(
            retired,
            "exporter did not retire the failed candidate's control link"
        );
        assert!(wrong_control.is_err());
        assert!(wrong_usb.is_err());
        assert_eq!(correct, Ok(Reply::Done));
        assert_eq!(execute(REMOTE, check(0, 0)), Err(Error::Denied));
        assert_eq!(service.execute(ADMIN, check(0, 0), 0), Err(Error::Deadline));
    });
    let Reply::Host(SetupReply::Status(status)) = service
        .execute(ADMIN, Command::Host(Setup::Status), u64::MAX)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(status.role, host::Role::Idle);
    assert_eq!(
        service.execute(ADMIN, Command::Sessions, u64::MAX),
        Ok(Reply::Sessions(vec![]))
    );
}

#[test]
fn idle_cleanup_retries_only_busy_replies_with_one_deadline() {
    use std::{
        collections::VecDeque,
        sync::Mutex,
        time::{Duration, Instant},
    };
    const EXHAUSTION_MS: u64 = 300;
    const UPPER_BOUND: Duration = Duration::from_secs(1);
    const ACCEPT_BOUND: Duration = Duration::from_secs(3);
    for (responses, expected, expected_calls) in [
        (
            vec![
                Err(Error::Exhausted),
                Err(Error::Exhausted),
                Ok(Reply::Done),
            ],
            Ok(()),
            Some(3),
        ),
        (vec![Err(Error::State)], Err(Error::State), Some(1)),
        (
            vec![Err(Error::Unavailable)],
            Err(Error::Unavailable),
            Some(1),
        ),
        (vec![], Err(Error::Deadline), None),
    ] {
        #[cfg(unix)]
        let root = Fixture::new();
        #[cfg(unix)]
        let endpoint = root.0.join("socket");
        #[cfg(windows)]
        let endpoint = PathBuf::from(format!(
            r"\\.\pipe\kb-clear-{}",
            knightbus_transport::security::epoch().unwrap()
        ));
        let listener = ipc::local::Listener::bind(&endpoint).unwrap();
        let deadlines = Arc::new(Mutex::new(vec![]));
        let observed = deadlines.clone();
        let worker = std::thread::spawn(move || {
            let end = Instant::now() + ACCEPT_BOUND;
            let connection = loop {
                if let Some(connection) = listener.accept().unwrap() {
                    break connection;
                }
                assert!(Instant::now() < end);
            };
            let responses = Mutex::new(VecDeque::from(responses));
            let _ = connection.serve(
                &ipc::local::Cancellation::default(),
                |_, command, deadline| match command {
                    Command::Info => Ok(Reply::Info {
                        version: CONTROL_VERSION,
                        epoch: 1,
                        now: 0,
                    }),
                    Command::Host(Setup::Clear) => {
                        observed.lock().unwrap().push(deadline);
                        responses
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or(Err(Error::Exhausted))
                    }
                    _ => panic!("cleanup must not replay another mutation"),
                },
            );
        });
        let mut client = Client::connect(&endpoint).unwrap();
        let start = Instant::now();
        // Correctness exchanges must tolerate a loaded CI host. The always-busy
        // case separately exercises a short budget; every case checks that retry
        // requests carry exactly the same absolute deadline.
        let timeout = if expected == Err(Error::Deadline) {
            EXHAUSTION_MS
        } else {
            TIMEOUT_MS
        };
        let result = client.clear_idle(timeout);
        let elapsed = start.elapsed();
        drop(client);
        worker.join().unwrap();
        assert_eq!(result, expected);
        if expected == Err(Error::Deadline) {
            assert!(
                elapsed < UPPER_BOUND,
                "cleanup exceeded its total budget: {elapsed:?}"
            );
        }
        let deadlines = deadlines.lock().unwrap();
        if let Some(count) = expected_calls {
            assert_eq!(deadlines.len(), count);
        }
        // The short exhaustion budget may expire before a loaded runner can
        // retry. The successful three-call case above proves retries preserve
        // the deadline; the always-busy case checks the total elapsed budget.
        assert!(
            deadlines.windows(2).all(|pair| pair[0] == pair[1]),
            "retries renewed the deadline"
        );
    }
}
