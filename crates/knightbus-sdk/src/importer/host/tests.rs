use super::*;
fn test_host() -> Host {
    let id = SessionId {
        epoch: 1,
        serial: 1,
    };
    let identity = Identity::generate().unwrap();
    let mut peers = Peers::default();
    peers
        .pair(identity.certificate().to_vec(), identity.peer())
        .unwrap();
    let peer = identity.peer();
    Host {
        identity,
        peers: Mutex::new(peers),
        config: Configuration {
            role: Role::Importer { peer },
            state: std::env::temp_dir(),
            usb: "127.0.0.1:1".parse().unwrap(),
            control: "127.0.0.1:2".parse().unwrap(),
            mdns_name: None,
        },
        epoch: 1,
        clock: Instant::now(),
        wake: Condvar::new(),
        budget: Budget::new(FORWARDING_RESOURCES),
        state: Mutex::new(State {
            stopped: false,
            cleanup_failed: false,
            generation: 0,
            inventory: BTreeMap::new(),
            discovery: None,
            descriptions: BTreeMap::new(),
            next: 1,
            subscription: 1,
            jobs: VecDeque::new(),
            sessions: [(
                id,
                Session {
                    id,
                    peer,
                    devices: vec![],
                    state: SessionState::Acquiring,
                    error: None,
                },
            )]
            .into(),
            events: [(1, (0, VecDeque::new()))].into(),
        }),
    }
}
fn admit(host: &Host, number: u64) -> SessionId {
    let key = DeviceKey {
        id: DeviceId(number),
        generation: 1,
    };
    host.state.lock().unwrap().inventory.insert(
        key,
        usbip::ListedDevice {
            device: usbip::Device {
                path: usbip::WireString::new(b"test").unwrap(),
                bus_id: key.id.bus_id(),
                bus_number: 1,
                device_number: number as u32,
                speed: 2,
                vendor_id: 1,
                product_id: 1,
                device_bcd: 1,
                class: 0,
                subclass: 0,
                protocol: 0,
                configuration: 1,
                configurations: 1,
                interfaces: 0,
            },
            interfaces: vec![],
        },
    );
    let Reply::Session(session) = host
        .execute(crate::runtime::ADMIN, Command::Attach(vec![key]), u64::MAX)
        .unwrap()
    else {
        panic!()
    };
    session.id
}
#[test]
fn forgetting_closed_sessions_releases_unreferenced_descriptors() {
    const CYCLES: usize = MAX_RETAINED_SESSIONS * 2;
    let host = test_host();
    host.state.lock().unwrap().sessions.clear();
    for number in 1..=CYCLES as u64 {
        let id = admit(&host, number);
        let key;
        {
            let mut state = host.state.lock().unwrap();
            key = state.sessions[&id].devices[0];
            let device = Device {
                key,
                wire: state.inventory[&key].device.clone(),
                configurations: vec![knightbus_core::Configuration {
                    value: 1,
                    interfaces: vec![],
                }],
            };
            state.descriptions.insert(key, device);
            state.jobs.clear();
        }
        host.update(id, SessionState::Closed, None);
        host.execute(crate::runtime::ADMIN, Command::Forget(id), u64::MAX)
            .unwrap();
        assert_eq!(
            host.execute(crate::runtime::ADMIN, Command::Inspect(key), u64::MAX),
            Err(Error::Unavailable)
        );
        assert!(host.state.lock().unwrap().descriptions.is_empty());
    }
}
#[test]
fn session_removal_preserves_descriptors_referenced_by_another_session() {
    let host = test_host();
    host.state.lock().unwrap().sessions.clear();
    let id = admit(&host, 1);
    let retained = SessionId {
        serial: id.serial + 1,
        ..id
    };
    let key;
    {
        let mut state = host.state.lock().unwrap();
        key = state.sessions[&id].devices[0];
        let device = Device {
            key,
            wire: state.inventory[&key].device.clone(),
            configurations: vec![],
        };
        state.descriptions.insert(key, device);
        let mut session = state.sessions[&id].clone();
        session.id = retained;
        state.sessions.insert(retained, session);
    }
    host.update(id, SessionState::Closed, None);
    host.execute(crate::runtime::ADMIN, Command::Forget(id), u64::MAX)
        .unwrap();
    assert!(matches!(
        host.execute(crate::runtime::ADMIN, Command::Inspect(key), u64::MAX),
        Ok(Reply::Inspection(_))
    ));
    // Automatic eviction uses the same cleanup as explicit dismissal.
    host.state.lock().unwrap().remove_session(retained);
    assert!(host.state.lock().unwrap().descriptions.is_empty());
}
#[test]
fn independent_imports_detach_and_shutdown_without_blocking_each_other() {
    use std::sync::mpsc;
    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    let host = test_host();
    host.state.lock().unwrap().sessions.clear();
    let first = admit(&host, 1);
    let second = admit(&host, 2);
    let (started, arrivals) = mpsc::channel();
    let (closed, departures) = mpsc::channel();
    std::thread::scope(|scope| {
        let runner = scope.spawn(|| {
            host.run_jobs(|id, _, _| {
                host.update(id, SessionState::Active, None);
                started.send(id).unwrap();
                let end = Instant::now() + TEST_TIMEOUT;
                while !host.cancelled(id) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert!(host.cancelled(id), "worker did not receive cancellation");
                closed.send(id).unwrap();
                Ok(())
            })
        });
        let mut active = [
            arrivals.recv_timeout(TEST_TIMEOUT).unwrap(),
            arrivals.recv_timeout(TEST_TIMEOUT).unwrap(),
        ];
        active.sort();
        assert_eq!(active, [first, second]);
        host.execute(crate::runtime::ADMIN, Command::Detach(first), u64::MAX)
            .unwrap();
        assert_eq!(departures.recv_timeout(TEST_TIMEOUT).unwrap(), first);
        assert_eq!(
            host.state.lock().unwrap().sessions[&second].state,
            SessionState::Active
        );
        host.shutdown();
        assert_eq!(departures.recv_timeout(TEST_TIMEOUT).unwrap(), second);
        assert_eq!(runner.join().unwrap(), Ok(()));
    });
    assert!(
        host.state
            .lock()
            .unwrap()
            .sessions
            .values()
            .all(|s| s.state == SessionState::Closed)
    );
    assert_eq!(host.budget.usage().bytes, 0);
}
#[test]
fn admission_bounds_active_imports_and_retains_quarantined_devices() {
    let host = test_host();
    host.state.lock().unwrap().sessions.clear();
    let first = admit(&host, 1);
    for number in 2..=MAX_IMPORT_ATTACHMENTS as u64 {
        admit(&host, number);
    }
    let old = DeviceKey {
        id: DeviceId(1),
        generation: 1,
    };
    let fresh = DeviceKey {
        generation: 2,
        ..old
    };
    {
        let mut state = host.state.lock().unwrap();
        let entry = state.inventory[&old].clone();
        state.inventory.insert(fresh, entry);
    }
    assert_eq!(
        host.execute(
            crate::runtime::ADMIN,
            Command::Attach(vec![fresh]),
            u64::MAX
        ),
        Err(Error::State)
    );
    host.update(first, SessionState::Quarantined, Some(Error::Cleanup));
    assert_eq!(
        host.execute(crate::runtime::ADMIN, Command::Forget(first), u64::MAX),
        Err(Error::State)
    );
    let other = DeviceKey {
        id: DeviceId(100),
        generation: 1,
    };
    {
        let mut state = host.state.lock().unwrap();
        let entry = state.inventory[&old].clone();
        state.inventory.insert(other, entry);
    }
    assert_eq!(
        host.execute(
            crate::runtime::ADMIN,
            Command::Attach(vec![other]),
            u64::MAX
        ),
        Err(Error::Exhausted)
    );
}
#[test]
fn cancellation_and_quarantine_are_monotonic_and_events_do_not_spin() {
    let id = SessionId {
        epoch: 1,
        serial: 1,
    };
    let host = test_host();
    host.update(id, SessionState::Draining, Some(Error::Cancelled));
    host.update(id, SessionState::Active, None);
    for _ in 0..100 {
        host.update(id, SessionState::Draining, None);
    }
    {
        let s = host.state.lock().unwrap();
        assert_eq!(s.sessions[&id].state, SessionState::Draining);
        assert_eq!(s.sessions[&id].error, Some(Error::Cancelled));
        assert_eq!(s.events[&1].1.len(), 1);
    }
    host.update(id, SessionState::Quarantined, Some(Error::Cleanup));
    host.update(id, SessionState::Draining, Some(Error::Cancelled));
    let admin = Caller {
        peer: PeerId([0; 32]),
        administrator: true,
    };
    host.execute(admin, Command::Detach(id), u64::MAX).unwrap();
    assert_eq!(
        host.execute(admin, Command::Forget(id), u64::MAX),
        Err(Error::State)
    );
    let s = host.state.lock().unwrap();
    assert_eq!(s.sessions[&id].state, SessionState::Quarantined);
    assert_eq!(s.sessions[&id].error, Some(Error::Cleanup));
    assert_eq!(s.events[&1].1.len(), 2);
}

#[test]
fn revocation_drains_every_session_and_prevents_new_admission() {
    let host = test_host();
    host.state.lock().unwrap().sessions.clear();
    let first = admit(&host, 1);
    let second = admit(&host, 2);
    let Role::Importer { peer } = host.config.role else {
        unreachable!()
    };
    host.revoke(peer).unwrap();
    for id in [first, second] {
        assert!(host.cancelled(id));
        let state = host.state.lock().unwrap();
        let session = &state.sessions[&id];
        assert_eq!(session.error, Some(Error::Denied));
        let devices = session.devices.clone();
        drop(state);
        assert_eq!(
            host.execute(crate::runtime::ADMIN, Command::Attach(devices), u64::MAX),
            Err(Error::Denied)
        );
    }
    host.revoke(peer).unwrap();
}

#[test]
fn failed_trust_refresh_preserves_the_cached_identity_and_peers() {
    let host = test_host();
    let peer = host.identity.peer();
    // The temporary directory itself is deliberately not an enrollment store.
    assert!(host.refresh_trust().is_err());
    assert!(host.peers.lock().unwrap().contains(peer));
    assert!(!host.cancelled(SessionId {
        epoch: 1,
        serial: 1
    }));
}

#[test]
fn unchanged_authenticated_inventory_preserves_keys_and_invalid_refresh_is_atomic() {
    let host = test_host();
    admit(&host, 1);
    let mut state = host.state.lock().unwrap();
    let entry = state.inventory.values().next().unwrap().clone();
    assert!(state.discover(vec![entry.clone()], vec![]).unwrap());
    let before = state.inventory.clone();
    assert!(!state.discover(vec![entry.clone()], vec![]).unwrap());
    assert_eq!(state.inventory, before);
    let mut invalid = entry.clone();
    invalid.device.bus_id = usbip::WireString::new(b"invalid").unwrap();
    assert_eq!(
        state.discover(vec![invalid], vec![]),
        Err(Error::Unsupported)
    );
    assert_eq!(state.inventory, before);
    let mut replacement = entry;
    replacement.device.product_id += 1;
    assert!(state.discover(vec![replacement], vec![]).unwrap());
    assert_ne!(state.inventory.keys().next(), before.keys().next());
}
