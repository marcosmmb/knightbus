use super::*;
use crate::runtime::{ADMIN, Managed};
use std::{collections::BTreeSet, sync::mpsc};

const TIMEOUT: Duration = Duration::from_secs(3);
const BLOCKED_WINDOW: Duration = Duration::from_millis(100);
const DEVICE: DeviceKey = DeviceKey {
    id: DeviceId(10),
    generation: 1,
};

struct Gate {
    command: Command,
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}
struct Host {
    gate: Mutex<Option<Gate>>,
    events: Mutex<Vec<&'static str>>,
    subscriptions: Mutex<BTreeSet<u64>>,
    inventory: Mutex<Vec<DeviceInfo>>,
}
impl Managed for Host {
    fn execute(&self, _: Caller, command: Command, _: u64) -> Result<Reply> {
        let gate = {
            let mut gate = self.gate.lock().unwrap();
            if gate.as_ref().is_some_and(|g| g.command == command) {
                gate.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            gate.entered.send(()).unwrap();
            gate.release.recv_timeout(TIMEOUT).unwrap();
        }
        match command {
            Command::Info => Ok(Reply::Info {
                version: CONTROL_VERSION,
                epoch: 1,
                now: 0,
            }),
            Command::Sessions => Ok(Reply::Sessions(vec![])),
            Command::List => Ok(Reply::Devices(self.inventory.lock().unwrap().clone())),
            Command::Subscribe => {
                let mut subscriptions = self.subscriptions.lock().unwrap();
                let id = subscriptions.last().copied().unwrap_or(0) + 1;
                subscriptions.insert(id);
                Ok(Reply::Subscription(id))
            }
            Command::Poll(id) => {
                if self.subscriptions.lock().unwrap().contains(&id) {
                    Ok(Reply::Event(None))
                } else {
                    Err(Error::Denied)
                }
            }
            Command::Unsubscribe(id) => {
                if self.subscriptions.lock().unwrap().remove(&id) {
                    Ok(Reply::Done)
                } else {
                    Err(Error::Denied)
                }
            }
            Command::Authorize { .. } => {
                self.events.lock().unwrap().push("grant");
                Ok(Reply::Done)
            }
            Command::Attach(_) => {
                self.events.lock().unwrap().push("attach");
                Ok(Reply::Done)
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn revoke(&self, _: PeerId) -> Result<()> {
        self.events.lock().unwrap().push("revoke");
        Ok(())
    }
    fn shutdown(&self) {
        self.events.lock().unwrap().push("shutdown");
    }
}
struct Fixture {
    service: Arc<Service>,
    host: Arc<Host>,
    peer: PeerId,
    root: PathBuf,
}
impl Fixture {
    fn new(command: Command) -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let root = std::env::temp_dir().join(format!(
            "kb-service-race-{}-{}",
            std::process::id(),
            security::epoch().unwrap()
        ));
        let service =
            Arc::new(Service::open_with_protection(&root, IdentityProtection::OwnerOnly).unwrap());
        let identity = security::Identity::generate().unwrap();
        let peer = identity.peer();
        Store::open(&root)
            .unwrap()
            .pair(identity.certificate().to_vec(), peer)
            .unwrap();
        let (entered, receiver) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let host = Arc::new(Host {
            gate: Mutex::new(Some(Gate {
                command,
                entered,
                release: wait,
            })),
            events: Mutex::new(vec![]),
            subscriptions: Mutex::new(BTreeSet::new()),
            inventory: Mutex::new(vec![]),
        });
        let runtime = Runtime::spawn(host.clone(), || Ok(())).unwrap();
        // Most tests need a retired worker, not a race with its immediate exit.
        runtime.join().unwrap();
        *service.selected.lock().unwrap() = Some(Selection {
            runtime,
            lease: None,
            retiring: Arc::new(AtomicBool::new(false)),
            subscriptions: Default::default(),
            config: Configuration {
                state: root.clone(),
                role: Role::Importer { peer },
                usb: "127.0.0.1:3337".parse().unwrap(),
                control: "127.0.0.1:3338".parse().unwrap(),
                mdns_name: None,
            },
        });
        (
            Self {
                service,
                host,
                peer,
                root,
            },
            receiver,
            release,
        )
    }
    fn grant(&self) -> Command {
        Command::Authorize {
            device: DEVICE,
            peer: self.peer,
            allow: true,
        }
    }
    fn revoke(&self) -> Command {
        Command::Host(host::Request::Revoke {
            fingerprint: security::display_fingerprint(self.peer),
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.service.selected.lock().unwrap().take();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn revoke_returns_busy_during_grant_dispatch_and_queries_remain_responsive() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    fixture.host.gate.lock().unwrap().as_mut().unwrap().command = fixture.grant();
    let grant = fixture.grant();
    let service = fixture.service.clone();
    let granting = std::thread::spawn(move || service.execute(ADMIN, grant, u64::MAX));
    entered.recv_timeout(TIMEOUT).unwrap();
    let service = fixture.service.clone();
    let revoke = fixture.revoke();
    let (started, starting) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let revoking = std::thread::spawn(move || {
        started.send(()).unwrap();
        let result = service.execute(ADMIN, revoke, u64::MAX);
        done.send(()).unwrap();
        result
    });
    starting.recv_timeout(TIMEOUT).unwrap();
    let responsive = finished.recv_timeout(BLOCKED_WINDOW).is_ok();
    let query = fixture.service.execute(ADMIN, Command::Sessions, u64::MAX);
    release.send(()).unwrap();
    assert_eq!(granting.join().unwrap(), Ok(Reply::Done));
    assert_eq!(revoking.join().unwrap(), Err(Error::Exhausted));
    assert!(responsive, "revocation waited for an admitted grant");
    assert_eq!(
        fixture.service.execute(ADMIN, fixture.revoke(), u64::MAX),
        Ok(Reply::Done)
    );
    assert_eq!(query, Ok(Reply::Sessions(vec![])));
    assert_eq!(*fixture.host.events.lock().unwrap(), ["grant", "revoke"]);
    assert_eq!(
        fixture.service.execute(ADMIN, fixture.grant(), u64::MAX),
        Err(Error::Denied)
    );
}

#[test]
fn attachment_returns_busy_during_clear_and_cannot_enter_the_old_runtime() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    let service = fixture.service.clone();
    let clearing = std::thread::spawn(move || {
        service.execute(ADMIN, Command::Host(host::Request::Clear), u64::MAX)
    });
    entered.recv_timeout(TIMEOUT).unwrap();
    let service = fixture.service.clone();
    let (started, starting) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let attaching = std::thread::spawn(move || {
        started.send(()).unwrap();
        let result = service.execute(ADMIN, Command::Attach(vec![DEVICE]), u64::MAX);
        done.send(()).unwrap();
        result
    });
    starting.recv_timeout(TIMEOUT).unwrap();
    let responsive = finished.recv_timeout(BLOCKED_WINDOW).is_ok();
    release.send(()).unwrap();
    assert_eq!(clearing.join().unwrap(), Ok(Reply::Done));
    assert_eq!(attaching.join().unwrap(), Err(Error::Exhausted));
    assert!(
        responsive,
        "attachment waited while the runtime was being cleared"
    );
    assert!(!fixture.host.events.lock().unwrap().contains(&"attach"));
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn unpaired_application_grants_are_denied_before_runtime_dispatch() {
    let (fixture, _, _) = Fixture::new(Command::Sessions);
    let unpaired = PeerId([42; 32]);
    for command in [
        Command::LeaseGrant {
            device: DEVICE,
            peer: unpaired,
            token: 1,
            ttl_ms: 100,
        },
        Command::RenewGrant {
            device: DEVICE,
            peer: unpaired,
            token: 1,
            ttl_ms: 100,
        },
    ] {
        assert_eq!(
            fixture.service.execute(ADMIN, command, u64::MAX),
            Err(Error::Denied)
        );
    }
    assert!(fixture.host.events.lock().unwrap().is_empty());
}

#[test]
fn import_lease_validates_limits_and_exact_owner() {
    for (token, ttl) in [
        ("0", 1),
        ("-1", 1),
        ("1", 0),
        ("1", host::MAX_IMPORT_LEASE_MS + 1),
    ] {
        assert!(ImportLease::new(token, ttl, 0).is_err());
    }
    let lease = ImportLease::new("18446744073709551615", host::MAX_IMPORT_LEASE_MS, 7).unwrap();
    assert_eq!(
        lease.expires.load(Ordering::Acquire),
        host::MAX_IMPORT_LEASE_MS + 7
    );
    assert_eq!(lease.owns("18446744073709551615"), Ok(()));
    assert_eq!(lease.owns("1"), Err(Error::Denied));
}

#[test]
fn import_lease_renewal_cannot_resurrect_expired_shared_ownership() {
    let lease = ImportLease::new("1", 10, 0).unwrap();
    let snapshot = lease.clone();
    let renewed = ImportLease::new("1", 100, 9).unwrap();
    assert_eq!(lease.renew(&renewed, 9), Ok(()));
    assert!(!snapshot.expire(10));
    assert!(snapshot.expire(109));
    assert_eq!(lease.renew(&renewed, 9), Err(Error::State));
    assert!(lease.expired(10));
}

#[test]
fn expiry_cancels_import_while_an_unrelated_mutation_is_stalled() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    fixture.host.gate.lock().unwrap().as_mut().unwrap().command = fixture.grant();
    let lease = ImportLease::new("1", host::MAX_IMPORT_LEASE_MS, 0).unwrap();
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lease = Some(lease.clone());
    let service = fixture.service.clone();
    let grant = fixture.grant();
    let granting = std::thread::spawn(move || service.execute(ADMIN, grant, u64::MAX));
    entered.recv_timeout(TIMEOUT).unwrap();
    lease.expires.store(0, Ordering::Release);
    let start = Instant::now();
    fixture.service.retire_import().unwrap();
    assert!(start.elapsed() < BLOCKED_WINDOW);
    assert!(fixture.host.events.lock().unwrap().contains(&"shutdown"));
    assert!(fixture.service.selected.lock().unwrap().is_some());
    // Every would-be mutation gets a bounded busy response, not a waiting worker.
    for _ in 0..MAX_CONNECTIONS {
        assert_eq!(
            fixture
                .service
                .execute(ADMIN, Command::Host(host::Request::Clear), u64::MAX),
            Err(Error::Exhausted)
        );
    }
    release.send(()).unwrap();
    assert_eq!(granting.join().unwrap(), Ok(Reply::Done));
    fixture.service.retire_import().unwrap();
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn clear_keeps_retiring_runtime_reserved_until_worker_exit() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    let (finish, finished) = mpsc::channel();
    let runtime = Runtime::spawn(fixture.host.clone(), move || {
        finished.recv_timeout(TIMEOUT).map_err(|_| Error::Deadline)
    })
    .unwrap();
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .runtime = runtime.clone();
    let clear = Command::Host(host::Request::Clear);
    assert_eq!(
        fixture.service.execute(ADMIN, clear.clone(), u64::MAX),
        Err(Error::Exhausted)
    );
    assert!(fixture.service.selected.lock().unwrap().is_some());
    assert_eq!(
        fixture
            .service
            .execute(ADMIN, Command::Attach(vec![DEVICE]), u64::MAX),
        Err(Error::State)
    );
    assert_eq!(
        fixture.service.execute(ADMIN, Command::Sessions, u64::MAX),
        Ok(Reply::Sessions(vec![]))
    );
    finish.send(()).unwrap();
    let end = Instant::now() + TIMEOUT;
    while !runtime.finished().unwrap() {
        assert!(Instant::now() < end);
        std::thread::yield_now();
    }
    assert_eq!(
        fixture.service.execute(ADMIN, clear, u64::MAX),
        Ok(Reply::Done)
    );
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn importer_activity_never_adopts_standalone_selection() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    for request in [
        host::Request::RenewImport {
            token: "1".into(),
            ttl_ms: 1000,
        },
        host::Request::ReleaseImport { token: "1".into() },
    ] {
        assert_eq!(
            fixture
                .service
                .execute(ADMIN, Command::Host(request), u64::MAX),
            Err(Error::Denied)
        );
    }
    assert!(fixture.host.events.lock().unwrap().is_empty());
}

#[test]
fn expired_importer_activity_rejects_renewal_and_admission_and_retires() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lease = Some(ImportLease {
        token: 1,
        expires: Arc::new(AtomicU64::new(0)),
    });
    assert_eq!(
        fixture.service.execute(
            ADMIN,
            Command::Host(host::Request::RenewImport {
                token: "1".into(),
                ttl_ms: 1000
            }),
            u64::MAX
        ),
        Err(Error::State)
    );
    assert_eq!(
        fixture
            .service
            .execute(ADMIN, Command::Attach(vec![DEVICE]), u64::MAX),
        Err(Error::State)
    );
    fixture.service.retire_import().unwrap();
    assert!(fixture.service.selected.lock().unwrap().is_none());
    assert!(!fixture.host.events.lock().unwrap().contains(&"attach"));
}

#[test]
fn releasing_another_applications_importer_is_denied() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lease = Some(ImportLease {
        token: 1,
        expires: Arc::new(AtomicU64::new(u64::MAX)),
    });
    assert_eq!(
        fixture.service.execute(
            ADMIN,
            Command::Host(host::Request::ReleaseImport { token: "2".into() }),
            u64::MAX
        ),
        Err(Error::Denied)
    );
    assert!(fixture.host.events.lock().unwrap().is_empty());
    assert_eq!(
        fixture.service.execute(
            ADMIN,
            Command::Host(host::Request::ReleaseImport { token: "1".into() }),
            u64::MAX
        ),
        Ok(Reply::Done)
    );
    fixture.service.retire_import().unwrap();
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn importer_activity_renewal_preserves_owner_and_extends_only_a_live_runtime() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    let (finish, finished) = mpsc::channel();
    {
        let mut selected = fixture.service.selected.lock().unwrap();
        let selection = selected.as_mut().unwrap();
        selection.runtime = Runtime::spawn(fixture.host.clone(), move || {
            finished
                .recv_timeout(TIMEOUT)
                .map_err(|_| Error::Deadline)?;
            Ok(())
        })
        .unwrap();
        selection.lease = Some(ImportLease {
            token: 17,
            expires: Arc::new(AtomicU64::new(u64::MAX)),
        });
    }
    assert_eq!(
        fixture.service.execute(
            ADMIN,
            Command::Host(host::Request::RenewImport {
                token: "18".into(),
                ttl_ms: 1000,
            }),
            u64::MAX
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        fixture.service.execute(
            ADMIN,
            Command::Host(host::Request::RenewImport {
                token: "17".into(),
                ttl_ms: host::MAX_IMPORT_LEASE_MS,
            }),
            u64::MAX
        ),
        Ok(Reply::Done)
    );
    let selected = fixture.service.selected.lock().unwrap().clone().unwrap();
    assert_eq!(selected.lease.as_ref().unwrap().token, 17);
    assert!(selected.lease.unwrap().expires.load(Ordering::Acquire) >= host::MAX_IMPORT_LEASE_MS);
    finish.send(()).unwrap();
}

#[test]
fn leased_import_refuses_to_replace_an_existing_runtime() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    let request = host::Request::LeaseImport {
        fingerprint: security::display_fingerprint(fixture.peer),
        usb: "127.0.0.1:3337".into(),
        control: "127.0.0.1:3338".into(),
        token: "42".into(),
        ttl_ms: host::MAX_IMPORT_LEASE_MS,
    };
    let encoded = serde_json::to_vec(&serde_json::json!({"kind":"host","value":request})).unwrap();
    let command = crate::json::command(&encoded).unwrap();
    assert_eq!(
        fixture.service.execute(ADMIN, command, u64::MAX),
        Err(Error::State)
    );
    assert!(
        fixture
            .service
            .selected
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .lease
            .is_none()
    );
}

#[test]
fn stale_connection_cannot_poll_or_remove_replacement_subscriptions() {
    use crate::ipc::local::Client;

    fn connect(
        path: &Path,
        listener: &Listener,
        service: Arc<Service>,
    ) -> (Client, std::thread::JoinHandle<Result<()>>) {
        let client = Client::connect(path).unwrap();
        let end = Instant::now() + TIMEOUT;
        let connection = loop {
            if let Some(connection) = listener.accept().unwrap() {
                break connection;
            }
            assert!(Instant::now() < end);
        };
        let worker = std::thread::spawn(move || {
            connection.serve(&service.stop, |caller, command, deadline| {
                service.execute(caller, command, deadline)
            })
        });
        (client, worker)
    }

    let (fixture, _, _) = Fixture::new(Command::Version);
    #[cfg(unix)]
    let path = fixture.root.join("sock");
    #[cfg(windows)]
    let path = PathBuf::from(format!(
        r"\\.\pipe\kb-subscriptions-{}",
        security::epoch().unwrap()
    ));
    let listener = Listener::bind(&path).unwrap();
    let (mut old, old_worker) = connect(&path, &listener, fixture.service.clone());
    let Reply::Subscription(old_id) = old.call(Command::Subscribe, u64::MAX).unwrap() else {
        panic!("expected a subscription");
    };
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lease = Some(ImportLease {
        token: 1,
        expires: Arc::new(AtomicU64::new(0)),
    });
    fixture.service.retire_import().unwrap();
    assert!(fixture.service.selected.lock().unwrap().is_none());

    let (replacement, _, _) = Fixture::new(Command::Version);
    *fixture.service.selected.lock().unwrap() = replacement.service.selected.lock().unwrap().take();
    let (mut current, current_worker) = connect(&path, &listener, fixture.service.clone());
    let Reply::Subscription(current_id) = current.call(Command::Subscribe, u64::MAX).unwrap()
    else {
        panic!("expected a subscription");
    };
    // Both native hosts allocated the same ID; their service IDs must differ.
    assert_eq!(
        *fixture.host.subscriptions.lock().unwrap(),
        *replacement.host.subscriptions.lock().unwrap()
    );
    assert_ne!(old_id, current_id);
    assert_eq!(
        old.call(Command::Poll(old_id), u64::MAX),
        Err(Error::Denied)
    );
    assert_eq!(
        old.call(Command::Poll(current_id), u64::MAX),
        Err(Error::Denied)
    );
    assert_eq!(
        old.call(Command::Unsubscribe(old_id), u64::MAX),
        Err(Error::Denied)
    );
    drop(old);
    assert_eq!(old_worker.join().unwrap(), Err(Error::Unavailable));
    assert_eq!(
        current.call(Command::Poll(current_id), u64::MAX),
        Ok(Reply::Event(None))
    );
    drop(current);
    assert_eq!(current_worker.join().unwrap(), Err(Error::Unavailable));
    assert!(replacement.host.subscriptions.lock().unwrap().is_empty());
}

#[test]
fn exhausted_service_subscription_ids_do_not_allocate_native_subscriptions() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    *fixture.service.subscription.lock().unwrap() = u64::MAX;
    assert_eq!(
        fixture.service.execute(ADMIN, Command::Subscribe, u64::MAX),
        Err(Error::Exhausted)
    );
    assert!(fixture.host.subscriptions.lock().unwrap().is_empty());
}

#[test]
fn expired_importer_retirement_waits_for_worker_without_blocking() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    let (finish, finished) = mpsc::channel();
    let runtime = Runtime::spawn(fixture.host.clone(), move || {
        finished.recv_timeout(TIMEOUT).map_err(|_| Error::Deadline)
    })
    .unwrap();
    {
        let mut selected = fixture.service.selected.lock().unwrap();
        let selection = selected.as_mut().unwrap();
        selection.runtime = runtime.clone();
        selection.lease = Some(ImportLease {
            token: 1,
            expires: Arc::new(AtomicU64::new(0)),
        });
    }
    let (done, completed) = mpsc::channel();
    let service = fixture.service.clone();
    let retiring = std::thread::spawn(move || {
        done.send(service.retire_import()).unwrap();
    });
    let result = completed.recv_timeout(BLOCKED_WINDOW);
    let retained = fixture.service.selected.lock().unwrap().is_some();
    let responsive = fixture.service.selection_changes.enter().is_ok();
    let stopped = runtime.stopped();
    // Always release the worker before assertions, including on regression.
    finish.send(()).unwrap();
    retiring.join().unwrap();
    assert_eq!(result, Ok(Ok(())), "retirement waited for the worker");
    assert!(
        retained,
        "selection must stay occupied until the worker exits"
    );
    assert!(responsive, "retirement held the selection change lock");
    assert!(stopped, "retirement must still request shutdown");
    let end = Instant::now() + TIMEOUT;
    while !runtime.finished().unwrap() {
        assert!(Instant::now() < end, "worker did not finish");
        std::thread::yield_now();
    }
    fixture.service.retire_import().unwrap();
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn prepared_export_checks_both_listeners_without_touching_the_backend() {
    let (fixture, _, _) = Fixture::new(Command::Sessions);
    let check = |usb: &str, control: &str| {
        Command::Host(host::Request::CheckExport {
            usb: usb.into(),
            control: control.into(),
        })
    };
    let matching = check("127.0.0.1:3337", "127.0.0.1:3338");
    // An importer cannot satisfy the check, even with matching addresses.
    assert_eq!(
        fixture.service.execute(ADMIN, matching.clone(), u64::MAX),
        Err(Error::State)
    );
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .config
        .role = Role::Exporter {
        registry: 1,
        capture: true,
        storage_unmounted: false,
        grants: vec![],
    };
    for command in [
        check("0.0.0.0:3337", "127.0.0.1:3338"),
        check("127.0.0.1:3337", "0.0.0.0:3338"),
    ] {
        assert_eq!(
            fixture.service.execute(ADMIN, command, u64::MAX),
            Err(Error::State)
        );
    }
    for _ in 0..2 {
        assert_eq!(
            fixture.service.execute(ADMIN, matching.clone(), u64::MAX),
            Ok(Reply::Done)
        );
    }
    assert!(fixture.host.events.lock().unwrap().is_empty());
    fixture.service.selected.lock().unwrap().take();
    assert_eq!(
        fixture.service.execute(ADMIN, matching, u64::MAX),
        Err(Error::State)
    );
}

#[test]
fn synchronous_setup_overrun_reports_deadline_and_keeps_committed_state() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    let service = fixture.service.clone();
    let worker = std::thread::spawn(move || {
        let deadline =
            service.clock.elapsed().as_millis() as u64 + BLOCKED_WINDOW.as_millis() as u64;
        service.execute(ADMIN, Command::Host(host::Request::Clear), deadline)
    });
    entered.recv_timeout(TIMEOUT).unwrap();
    std::thread::sleep(BLOCKED_WINDOW);
    release.send(()).unwrap();
    assert_eq!(worker.join().unwrap(), Err(Error::Deadline));
    assert!(fixture.service.selected.lock().unwrap().is_none());
    // Explicit retirement and the final Runtime drop both request shutdown.
    assert_eq!(
        *fixture.host.events.lock().unwrap(),
        vec!["shutdown", "shutdown"]
    );
}

#[test]
fn clear_preserves_every_other_owners_idle_grant_and_busy_device() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .config
        .role = Role::Exporter {
        registry: 1,
        capture: true,
        storage_unmounted: false,
        grants: vec![],
    };
    let idle = DeviceInfo {
        name: None,
        key: DEVICE,
        busy: false,
        shared: false,
        vendor: 1,
        product: 1,
        speed: 2,
        class: 0,
    };
    let clear = Command::Host(host::Request::Clear);
    for (shared, busy) in [(true, false), (false, true)] {
        let mut other = idle.clone();
        other.key.id = DeviceId(11);
        other.shared = shared;
        other.busy = busy;
        *fixture.host.inventory.lock().unwrap() = vec![idle.clone(), other];
        assert_eq!(
            fixture.service.execute(ADMIN, clear.clone(), u64::MAX),
            Err(Error::State)
        );
        assert!(fixture.service.selected.lock().unwrap().is_some());
        assert!(!fixture.host.events.lock().unwrap().contains(&"shutdown"));
        assert!(
            Store::open(&fixture.root)
                .unwrap()
                .peers()
                .unwrap()
                .contains(fixture.peer)
        );
    }
    *fixture.host.inventory.lock().unwrap() = vec![idle];
    assert_eq!(
        fixture.service.execute(ADMIN, clear, u64::MAX),
        Ok(Reply::Done)
    );
    assert!(fixture.service.selected.lock().unwrap().is_none());
    assert!(
        Store::open(&fixture.root)
            .unwrap()
            .peers()
            .unwrap()
            .contains(fixture.peer)
    );
}

#[test]
fn clear_refuses_an_importer_owned_by_an_activity_before_its_first_attachment() {
    let (fixture, _, _) = Fixture::new(Command::Version);
    fixture
        .service
        .selected
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .lease = Some(ImportLease::new("42", host::MAX_IMPORT_LEASE_MS, 0).unwrap());
    assert_eq!(
        fixture
            .service
            .execute(ADMIN, Command::Host(host::Request::Clear), u64::MAX),
        Err(Error::State)
    );
    assert!(!fixture.host.events.lock().unwrap().contains(&"shutdown"));
    assert!(fixture.service.selected.lock().unwrap().is_some());
}
