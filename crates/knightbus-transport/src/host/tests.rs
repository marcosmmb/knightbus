use super::*;

#[test]
fn failed_trust_reload_keeps_live_leases_and_a_later_revocation_closes_them() {
    use crate::security::{Store, display_fingerprint};
    let root = std::env::temp_dir().join(format!(
        "kb-host-reload-{}-{}",
        std::process::id(),
        crate::security::epoch().unwrap()
    ));
    Store::initialize(&root).unwrap();
    let store = Store::open(&root).unwrap();
    let peer = Identity::generate().unwrap();
    store
        .pair(peer.certificate().to_vec(), peer.peer())
        .unwrap();
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, store.identity().unwrap(), store.peers().unwrap());
    let lease = Arc::new(Lease::new());
    host.state
        .lock()
        .unwrap()
        .open_link(peer.peer(), [42; TICKET_BYTES], lease.clone())
        .unwrap();
    let snapshot = host.state.lock().unwrap().peers.clone();
    host.refresh(&store).unwrap();
    assert!(Arc::ptr_eq(&snapshot, &host.state.lock().unwrap().peers));
    let record = root.join(format!("peer-{}", display_fingerprint(peer.peer())));
    // Corrupt an existing protected record; refresh must finish reading and
    // validating the complete snapshot before changing in-memory enrollment.
    let contents = std::fs::read(&record).unwrap();
    std::fs::write(&record, b"truncated certificate").unwrap();
    assert!(host.refresh(&store).is_err());
    assert!(host.state.lock().unwrap().peers.contains(peer.peer()));
    assert_eq!(lease.check(), Ok(()));
    assert!(!host.stop.is_cancelled());
    std::fs::write(&record, contents).unwrap();
    store.revoke(peer.peer()).unwrap();
    host.refresh(&store).unwrap();
    assert!(!host.state.lock().unwrap().peers.contains(peer.peer()));
    assert_eq!(lease.check(), Err(Error::Unavailable));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn audit_overflow_preserves_earlier_records_and_ignores_anonymous_failures() {
    let engine = Engine::new(
        crate::exporter::Mono::default(),
        Config::default(),
        1,
        |_| Ok(knightbus_core::exporter::Group::default()),
    )
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), Peers::default());
    host.record(AuditKind::Paired, None, None);
    for _ in 1..MAX_AUDIT {
        host.record(AuditKind::Permission, None, None);
    }
    host.record(AuditKind::Revoked, None, None);
    host.anonymous_failures
        .fetch_add(MAX_AUDIT as u64, Ordering::Relaxed);
    assert!(matches!(host.audit().unwrap().kind, AuditKind::Paired));
    for _ in 1..MAX_AUDIT {
        assert!(matches!(host.audit().unwrap().kind, AuditKind::Permission));
    }
    assert!(matches!(host.audit().unwrap().kind, AuditKind::Overflow));
    assert!(host.audit().is_none());
    assert_eq!(host.anonymous_failures(), MAX_AUDIT as u64);
}

#[test]
fn transient_listener_errors_keep_the_host_running() {
    use std::io::{Error as IoError, ErrorKind};
    for kind in [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::Interrupted,
        ErrorKind::WouldBlock,
        ErrorKind::OutOfMemory,
    ] {
        assert_eq!(retry_listener_error(&IoError::from(kind)), Ok(()));
    }
    for kind in [ErrorKind::InvalidInput, ErrorKind::NotConnected] {
        assert_eq!(
            retry_listener_error(&IoError::from(kind)),
            Err(Error::Unavailable)
        );
    }
}

#[test]
fn queued_connections_survive_an_exhausted_readiness_batch() {
    let usb = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = usb.local_addr().unwrap();
    let mut listeners = Listeners::new(usb, control).unwrap();
    let clients: Vec<_> = (0..ACCEPT_BATCH + 1)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    assert_eq!(
        listeners.accept(MAX_CONNECTIONS).unwrap().len(),
        ACCEPT_BATCH
    );
    // No new connection arrives to produce another edge.
    assert_eq!(listeners.accept(MAX_CONNECTIONS).unwrap().len(), 1);
    drop(clients);
}

#[test]
fn links_require_pairing_and_respect_the_per_peer_limit() {
    let identity = Identity::generate().unwrap();
    let peer = identity.peer();
    let mut state = State {
        peers: Arc::new(Peers::default()),
        waiting_usb: BTreeMap::new(),
        links: BTreeMap::new(),
        next: 0,
    };
    let open =
        |state: &mut State| state.open_link(peer, [42; TICKET_BYTES], Arc::new(Lease::new()));
    assert_eq!(open(&mut state), Err(Error::Denied));
    Arc::make_mut(&mut state.peers)
        .pair(identity.certificate().to_vec(), peer)
        .unwrap();
    for _ in 0..MAX_LINKS_PER_PEER {
        open(&mut state).unwrap();
    }
    assert_eq!(open(&mut state), Err(Error::Exhausted));
    state.links.remove(&1);
    open(&mut state).unwrap();
}

#[test]
fn excess_notifications_request_a_resnapshot() {
    let events = Mutex::new(std::collections::VecDeque::new());
    for sequence in 1..=MAX_EVENTS as u64 + 1 {
        Remote::push_event(
            &events,
            Event {
                kind: EventKind::Inventory,
                sequence,
                session: None,
            },
        )
        .unwrap();
    }
    let queue = events.lock().unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].kind, EventKind::Resync);
    assert_eq!(queue[0].sequence, MAX_EVENTS as u64 + 1);
}

#[test]
fn remote_admission_cannot_use_reserved_management_slots() {
    let usb = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = usb.local_addr().unwrap();
    let mut listeners = Listeners::new(usb, control).unwrap();
    let clients: Vec<_> = (0..MAX_CONNECTIONS)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    let capacity = MAX_CONNECTIONS - MANAGEMENT_RESERVE;
    let mut accepted = listeners.accept(capacity).unwrap();
    accepted.extend(listeners.accept(capacity - accepted.len()).unwrap());
    assert_eq!(accepted.len(), capacity);
    assert!(accepted.iter().all(|(channel, _)| *channel == Channel::Usb));
    drop(clients);
}

#[test]
fn tickets_are_peer_bound_expiring_and_consumed_once() {
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let mut peers = Peers::default();
    for identity in [&first, &second] {
        peers
            .pair(identity.certificate().to_vec(), identity.peer())
            .unwrap();
    }
    let mut state = State {
        peers: Arc::new(peers),
        waiting_usb: BTreeMap::new(),
        links: BTreeMap::new(),
        next: 1,
    };
    state.links.insert(
        1,
        Link {
            peer: first.peer(),
            ticket: Some([42; TICKET_BYTES]),
            issued: Instant::now(),
            lease: Arc::new(Lease::new()),
        },
    );
    assert!(matches!(
        state.consume_ticket(second.peer(), &[42; TICKET_BYTES]),
        Err(Error::Denied)
    ));
    state
        .consume_ticket(first.peer(), &[42; TICKET_BYTES])
        .unwrap();
    assert!(matches!(
        state.consume_ticket(first.peer(), &[42; TICKET_BYTES]),
        Err(Error::Denied)
    ));
    let link = state.links.get_mut(&1).unwrap();
    link.ticket = Some([43; TICKET_BYTES]);
    link.issued = Instant::now() - TIMEOUT;
    assert!(matches!(
        state.consume_ticket(first.peer(), &[43; TICKET_BYTES]),
        Err(Error::Deadline)
    ));
    Arc::make_mut(&mut state.peers).revoke(first.peer());
    assert!(matches!(
        state.consume_ticket(first.peer(), &[43; TICKET_BYTES]),
        Err(Error::Denied)
    ));
}
#[test]
fn an_expired_heartbeat_cannot_resurrect_a_lease() {
    let lease = Lease::new();
    *lease.last.lock().unwrap() = Instant::now() - LEASE_TIMEOUT;
    assert_eq!(lease.renew(), Err(Error::Deadline));
    assert_eq!(lease.check(), Err(Error::Deadline));
    let lease = Lease::new();
    lease.close();
    lease.close();
    assert_eq!(lease.renew(), Err(Error::Unavailable));
}

#[test]
fn completion_scheduler_progresses_while_admission_state_is_locked() {
    use std::{sync::mpsc, task::Poll};
    struct Backend {
        progress: mpsc::Sender<()>,
        ready: Arc<AtomicBool>,
    }
    impl ExporterBackend for Backend {
        fn set_waker(&mut self, _: Option<Waker>) {}
        fn manages_topology(&self) -> bool {
            false
        }
        fn poll_removed(&mut self) -> Option<DeviceKey> {
            None
        }
        fn claim(&mut self, _: SessionId, _: &Device) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn submit(
            &mut self,
            _: TransferId,
            transfer: Transfer,
        ) -> std::result::Result<(), (Error, Transfer)> {
            Err((Error::Unsupported, transfer))
        }
        fn cancel(&mut self, _: TransferId) {}
        fn poll_completion(&mut self) -> Option<(TransferId, Completion)> {
            if self.ready.swap(false, Ordering::AcqRel) {
                self.progress.send(()).unwrap();
            }
            None
        }
        fn release(&mut self, _: SessionId, _: DeviceKey) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    const WAIT: Duration = Duration::from_secs(3);
    let (progress, observed) = mpsc::channel();
    let ready = Arc::new(AtomicBool::new(true));
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(Backend {
            progress,
            ready: ready.clone(),
        })
    })
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), Peers::default());
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| host.drive_engine());
        observed.recv_timeout(WAIT).unwrap();
        // Admission/trust work requires this lock; the engine must not.
        let admission = host.state.lock().unwrap();
        ready.store(true, Ordering::Release);
        host.wakes.signal();
        observed.recv_timeout(WAIT).unwrap();
        drop(admission);
        host.shutdown();
        worker.join().unwrap().unwrap();
    });
}

#[test]
fn usb_waiting_reservations_are_ticket_backed_peer_fair_and_released_on_drop() {
    let identity = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let mut peers = Peers::default();
    for peer in [&identity, &other] {
        peers
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
    }
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), peers);
    assert!(matches!(
        host.admit_usb(identity.peer()),
        Err(Error::Denied)
    ));
    for peer in [identity.peer(), other.peer()] {
        host.state
            .lock()
            .unwrap()
            .open_link(peer, [42; TICKET_BYTES], Arc::new(Lease::new()))
            .unwrap();
    }
    let first = host.admit_usb(identity.peer()).unwrap();
    assert!(host.admit_usb(identity.peer()).is_err());
    let second = host.admit_usb(other.peer()).unwrap();
    drop(first);
    let retry = host.admit_usb(identity.peer()).unwrap();
    host.state
        .lock()
        .unwrap()
        .consume_ticket(identity.peer(), &[42; TICKET_BYTES])
        .unwrap();
    drop(retry);
    assert!(matches!(
        host.admit_usb(identity.peer()),
        Err(Error::Denied)
    ));
    drop(second);
    assert!(host.state.lock().unwrap().waiting_usb.is_empty());
}

#[test]
fn host_rejects_ticketless_authenticated_usb_before_allocating_a_worker() {
    let server = Identity::generate().unwrap();
    let peer = Identity::generate().unwrap();
    let server_id = server.peer();
    let mut peers = Peers::default();
    for identity in [&server, &peer] {
        peers
            .pair(identity.certificate().to_vec(), identity.peer())
            .unwrap();
    }
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, server, peers.clone());
    let usb = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_address = usb.local_addr().unwrap();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let control_address = control.local_addr().unwrap();
    std::thread::scope(|scope| {
        let runner = scope.spawn(|| host.run(usb, control, None, None));
        // A ticketless authenticated stream closes immediately, rather than
        // waiting for the normal ticket receive timeout in a worker.
        let stream = Stream::connect(
            TcpStream::connect(usb_address).unwrap(),
            &peer,
            &peers,
            server_id,
            Channel::Usb,
            TIMEOUT,
        )
        .unwrap();
        let mut wire = Framed::new(stream).unwrap();
        let result = wire.receive(TIMEOUT);
        let remote = Remote::connect(
            TcpStream::connect(control_address).unwrap(),
            &peer,
            &peers,
            server_id,
        );
        let waiting = host.state.lock().unwrap().waiting_usb.len();
        let management_admitted = remote.is_ok();
        host.shutdown();
        drop(remote);
        runner.join().unwrap().unwrap();
        assert!(matches!(result, Err(Error::Unavailable)));
        assert_eq!(waiting, 0);
        assert!(management_admitted);
    });
}

#[test]
fn telemetry_flood_preserves_security_audit_capacity_and_counts_loss() {
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), Peers::default());
    for _ in 0..MAX_AUDIT {
        host.record(AuditKind::Connected, None, None);
    }
    host.record(AuditKind::Permission, None, None);
    host.record(AuditKind::Revoked, None, None);
    let mut kinds = vec![];
    while let Some(record) = host.audit() {
        kinds.push(record.kind);
    }
    assert!(kinds.contains(&AuditKind::Permission));
    assert!(kinds.contains(&AuditKind::Revoked));
    assert_eq!(kinds.last(), Some(&AuditKind::Overflow));
    assert_eq!(host.audit_dropped(), SECURITY_AUDIT_RESERVE as u64);
}

#[test]
fn grant_loss_closes_excess_links_and_invalidates_their_tickets() {
    let identity = Identity::generate().unwrap();
    let mut peers = Peers::default();
    peers
        .pair(identity.certificate().to_vec(), identity.peer())
        .unwrap();
    let mut state = State {
        peers: Arc::new(peers),
        waiting_usb: BTreeMap::new(),
        links: BTreeMap::new(),
        next: 0,
    };
    let mut leases = vec![];
    for _ in 0..MAX_LINKS_PER_PEER {
        let lease = Arc::new(Lease::new());
        state
            .open_link(identity.peer(), [42; TICKET_BYTES], lease.clone())
            .unwrap();
        leases.push(lease);
    }
    state.enforce_link_limits(|_| true);
    assert!(leases.iter().all(|lease| lease.check().is_ok()));
    state.enforce_link_limits(|_| false);
    assert_eq!(state.links.len(), MAX_UNGRANTED_LINKS);
    assert!(
        leases[..MAX_UNGRANTED_LINKS]
            .iter()
            .all(|lease| lease.check().is_ok())
    );
    assert!(
        leases[MAX_UNGRANTED_LINKS..]
            .iter()
            .all(|lease| lease.check() == Err(Error::Unavailable))
    );
    state.enforce_link_limits(|_| true);
    assert_eq!(state.links.len(), MAX_UNGRANTED_LINKS);
}

#[test]
fn a_waiting_usb_peer_does_not_block_a_later_peers_control_or_ticket() {
    let server = Identity::generate().unwrap();
    let first = Identity::generate().unwrap();
    let later = Identity::generate().unwrap();
    let server_id = server.peer();
    let mut peers = Peers::default();
    for identity in [&server, &first, &later] {
        peers
            .pair(identity.certificate().to_vec(), identity.peer())
            .unwrap();
    }
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, server, peers.clone());
    let usb = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_address = usb.local_addr().unwrap();
    let control_address = control.local_addr().unwrap();
    let connect = |address| TcpStream::connect(address).map_err(|_| Error::Unavailable);
    std::thread::scope(|scope| {
        let runner = scope.spawn(|| host.run(usb, control, None, None));
        let result = (|| -> Result<()> {
            let first_control =
                Remote::connect(connect(control_address)?, &first, &peers, server_id)?;
            // Authenticate but withhold the ticket, keeping the actual host worker waiting.
            let waiting = Stream::connect(
                connect(usb_address)?,
                &first,
                &peers,
                server_id,
                Channel::Usb,
                TIMEOUT,
            )?;
            let deadline = Instant::now() + TIMEOUT;
            while host.state.lock().unwrap().waiting_usb.get(&first.peer()) != Some(&1) {
                if Instant::now() >= deadline {
                    return Err(Error::Deadline);
                }
                std::thread::yield_now();
            }
            let mut later_control =
                Remote::connect(connect(control_address)?, &later, &peers, server_id)?;
            let later_usb = later_control.usb(connect(usb_address)?, &later, &peers)?;
            let deadline = Instant::now() + TIMEOUT;
            loop {
                let state = host.state.lock().unwrap();
                if state
                    .links
                    .values()
                    .any(|link| link.peer == later.peer() && link.ticket.is_none())
                {
                    assert_eq!(state.waiting_usb.get(&first.peer()), Some(&1));
                    break;
                }
                drop(state);
                if Instant::now() >= deadline {
                    return Err(Error::Deadline);
                }
                std::thread::yield_now();
            }
            later_control.check()?;
            drop((waiting, later_usb, first_control, later_control));
            Ok(())
        })();
        host.shutdown();
        runner.join().unwrap().unwrap();
        result.unwrap();
        assert!(host.state.lock().unwrap().waiting_usb.is_empty());
    });
}

#[test]
fn subscribed_control_events_arrive_without_ping_or_housekeeping() {
    // Allow scheduler noise while staying strictly below the one-second fallback.
    const EVENT_WINDOW: Duration = Duration::from_millis(750);
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), Peers::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let caller = Caller {
        peer: PeerId([1; PEER_ID_BYTES]),
        administrator: true,
    };
    let lease = Arc::new(Lease::new());
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            host.control_loop(
                Stream::insecure_loopback(server).unwrap(),
                caller,
                &lease,
                [1; TICKET_BYTES],
            )
        });
        let mut wire = Framed::new(Stream::insecure_loopback(socket).unwrap()).unwrap();
        assert!(matches!(
            Message::decode(&wire.receive(TIMEOUT).unwrap().unwrap()).unwrap(),
            Message::Hello(_)
        ));
        assert!(matches!(
            Message::decode(&wire.receive(TIMEOUT).unwrap().unwrap()).unwrap(),
            Message::Inventory(_)
        ));
        let key = DeviceKey {
            id: DeviceId(1),
            generation: 1,
        };
        host.engine
            .lock()
            .unwrap()
            .register(Device {
                key,
                wire: usbip::Device {
                    path: usbip::WireString::new(b"event fixture").unwrap(),
                    bus_id: key.id.bus_id(),
                    bus_number: 1,
                    device_number: 1,
                    speed: 3,
                    vendor_id: 0x1209,
                    product_id: 1,
                    device_bcd: 0x100,
                    class: 0,
                    subclass: 0,
                    protocol: 0,
                    configuration: 1,
                    configurations: 1,
                    interfaces: 1,
                },
                configurations: vec![Configuration {
                    value: 1,
                    interfaces: vec![Interface {
                        number: 0,
                        alternate: 0,
                        class: usbip::Interface {
                            class: 0xff,
                            subclass: 0,
                            protocol: 0,
                        },
                        endpoints: vec![],
                    }],
                }],
            })
            .unwrap();
        // No bytes are sent by this client after the connection handshake.
        let received = wire.receive(EVENT_WINDOW);
        lease.close();
        drop(wire);
        let _ = worker.join().unwrap();
        assert!(matches!(
            Message::decode(
                &received
                    .unwrap()
                    .expect("event must wake receiver before housekeeping")
            )
            .unwrap(),
            Message::Event(Event {
                kind: EventKind::Inventory,
                ..
            })
        ));
    });
}

#[test]
fn standalone_management_does_not_wait_for_network_housekeeping() {
    const RESPONSE_WINDOW: Duration = Duration::from_millis(750);
    const LISTENER_SETTLE: Duration = Duration::from_millis(50);
    let root =
        std::env::temp_dir().join(format!("kb-accept-{}", crate::security::epoch().unwrap()));
    knightbus_ipc::private::Directory::open(&root).unwrap();
    #[cfg(unix)]
    let endpoint = root.join("ipc");
    #[cfg(windows)]
    let endpoint = std::path::PathBuf::from(format!(
        r"\\.\pipe\kb-accept-{}",
        crate::security::epoch().unwrap()
    ));
    let management = knightbus_ipc::local::Listener::bind(&endpoint).unwrap();
    let engine = Engine::new(crate::Mono::default(), Config::default(), 1, |_| {
        Ok(knightbus_core::exporter::Group::default())
    })
    .unwrap();
    let host = Host::new(engine, Identity::generate().unwrap(), Peers::default());
    let usb = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| host.run(usb, control, Some(&management), None));
        std::thread::sleep(LISTENER_SETTLE);
        let result = (|| {
            let mut client = knightbus_ipc::local::Client::connect(&endpoint)?;
            client.call_with_timeout(Command::Info, u64::MAX, RESPONSE_WINDOW)
        })();
        host.shutdown(); // Also cancels an idle local accept without a timer tick.
        worker.join().unwrap().unwrap();
        assert!(matches!(result, Ok(Reply::Info { .. })));
    });
    drop(management);
    std::fs::remove_dir_all(root).unwrap();
}
