use crate::{
    server::{Factory, Server, Signal},
    wire::{self, Event, Request},
};
use knightbus_core::*;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    task::{Poll, Waker},
};

pub(crate) const SESSION: SessionId = SessionId {
    epoch: 11,
    serial: 7,
};
pub(crate) fn model() -> Device {
    let descriptor = [18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1];
    let config = vec![
        9, 2, 32, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 0xff, 0, 0, 0, 7, 5, 0x81, 2, 64, 0, 0, 7,
        5, 2, 2, 64, 0, 0,
    ];
    descriptors::device(
        DeviceKey {
            id: DeviceId(1),
            generation: 1,
        },
        descriptors::Address {
            path: b"fixture",
            bus: 1,
            device: 1,
        },
        2,
        &descriptor,
        &[config],
        1,
    )
    .unwrap()
}
pub(crate) fn budget() -> Budget {
    Budget::new(ResourceLimits {
        bytes: 4 * 1024 * 1024,
        requests: wire::MAX_REQUESTS,
    })
}
pub(crate) fn transfer(budget: &Budget, sequence: u32) -> Transfer {
    Transfer::new(
        budget,
        usbip::SubmitHeader {
            seqnum: sequence,
            device_id: model().wire.wire_id().unwrap(),
            direction: usbip::Direction::In,
            endpoint: 1,
            transfer_flags: 0,
            transfer_buffer_length: 8,
            start_frame: 0,
            number_of_packets: 0,
            interval: 0,
            setup: [0; 8],
        },
        &[],
    )
    .unwrap()
}
#[derive(Default)]
pub(crate) struct NativeState {
    pub(crate) pending: BTreeMap<TransferId, Transfer>,
    cancelled: BTreeSet<TransferId>,
    complete: VecDeque<(TransferId, Completion)>,
    pub(crate) release_error: bool,
    releases: usize,
    wake: Option<Waker>,
}
impl NativeState {
    pub(crate) fn finish(&mut self) {
        for (id, mut transfer) in std::mem::take(&mut self.pending) {
            transfer.buffer_mut().fill(42);
            self.complete.push_back((
                id,
                Completion {
                    transfer,
                    status: 0,
                    actual_length: 8,
                    start_frame: 0,
                },
            ));
        }
        if let Some(wake) = &self.wake {
            wake.wake_by_ref();
        }
    }
}
pub(crate) struct Fake(pub(crate) Arc<Mutex<NativeState>>);
impl Factory for Fake {
    fn inspect(&mut self, registry: u64) -> Result<Device> {
        if registry == 1 {
            Ok(model())
        } else {
            Err(Error::NotFound)
        }
    }
    fn exporter(
        &mut self,
        registry: u64,
        _: bool,
        generation: u64,
        _: &Budget,
    ) -> Result<(Device, Box<dyn ExporterBackend + Send>)> {
        let mut device = self.inspect(registry)?;
        device.key.generation = generation;
        Ok((device, Box::new(Fake(self.0.clone()))))
    }
    fn importer(
        &mut self,
        _: DescriptorSet,
        _: &Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>> {
        Err(Error::Unsupported)
    }
}
impl ExporterBackend for Fake {
    fn set_waker(&mut self, waker: Option<Waker>) {
        self.0.lock().unwrap().wake = waker;
    }
    fn manages_topology(&self) -> bool {
        true
    }
    fn poll_removed(&mut self) -> Option<DeviceKey> {
        None
    }
    fn claim(&mut self, _: SessionId, _: &Device) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn submit(
        &mut self,
        id: TransferId,
        transfer: Transfer,
    ) -> std::result::Result<(), (Error, Transfer)> {
        self.0.lock().unwrap().pending.insert(id, transfer);
        Ok(())
    }
    fn cancel(&mut self, id: TransferId) {
        self.0.lock().unwrap().cancelled.insert(id);
    }
    fn poll_completion(&mut self) -> Option<(TransferId, Completion)> {
        self.0.lock().unwrap().complete.pop_front()
    }
    fn release(&mut self, _: SessionId, _: DeviceKey) -> Poll<Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.releases += 1;
        if !state.pending.is_empty() {
            return Poll::Pending;
        }
        Poll::Ready(if state.release_error {
            Err(Error::Cleanup)
        } else {
            Ok(())
        })
    }
}

fn server() -> (Server<Fake>, Arc<Mutex<NativeState>>) {
    let native = Arc::new(Mutex::new(NativeState::default()));
    (
        Server {
            factory: Fake(native.clone()),
            budget: budget(),
            next: 0,
            entries: BTreeMap::new(),
            output: Arc::default(),
            wake: Arc::new(Signal::default()),
            stopping: false,
            error: None,
            endpoint: None,
        },
        native,
    )
}
fn open(server: &mut Server<Fake>) -> u64 {
    server
        .request(Request::Export {
            id: 1,
            registry: 1,
            storage: false,
        })
        .unwrap();
    let Event::Opened {
        result: Ok((handle, _)),
        ..
    } = server.output.pop().unwrap()
    else {
        panic!("open");
    };
    server
        .request(Request::Claim {
            handle,
            session: SESSION.into(),
        })
        .unwrap();
    server.tick().unwrap();
    assert!(matches!(
        server.output.pop(),
        Some(Event::Claimed { result: Ok(()), .. })
    ));
    handle
}
fn submit(server: &mut Server<Fake>, handle: u64, sequence: u32) -> Result<()> {
    let frame = wire::submit_bytes(&transfer(&budget(), sequence)).unwrap();
    server.request(Request::Submit {
        handle,
        session: SESSION.into(),
        frame,
    })
}

#[test]
fn disconnect_cancels_but_retains_native_storage_until_terminal_completion() {
    let (mut server, native) = server();
    let handle = open(&mut server);
    submit(&mut server, handle, 9).unwrap();
    assert_eq!(server.budget.usage().requests, 1);
    server.stop(Some(Error::Unavailable));
    server.tick().unwrap();
    assert_eq!(server.entries.len(), 1);
    assert_eq!(server.budget.usage().requests, 1);
    assert_eq!(native.lock().unwrap().releases, 0);
    assert!(native.lock().unwrap().cancelled.contains(&TransferId {
        session: SESSION,
        sequence: 9
    }));
    native.lock().unwrap().finish();
    server.tick().unwrap();
    assert!(server.entries.is_empty());
    assert_eq!(server.budget.usage().requests, 0);
    assert_eq!(server.error, Some(Error::Unavailable));
}

#[test]
fn failed_release_stays_quarantined_and_is_retried() {
    let (mut server, native) = server();
    open(&mut server);
    native.lock().unwrap().release_error = true;
    server.stop(Some(Error::Cancelled));
    assert!(server.tick().unwrap());
    assert_eq!(server.entries.len(), 1);
    native.lock().unwrap().release_error = false;
    server.tick().unwrap();
    assert!(server.entries.is_empty());
    assert_eq!(native.lock().unwrap().releases, 2);
}

#[test]
fn stale_handles_wrong_sessions_and_duplicate_submissions_never_reach_native() {
    let (mut server, native) = server();
    let handle = open(&mut server);
    assert_eq!(submit(&mut server, handle + 1, 1), Err(Error::NotFound));
    let frame = wire::submit_bytes(&transfer(&budget(), 1)).unwrap();
    assert_eq!(
        server.request(Request::Submit {
            handle,
            session: wire::Session(SESSION.epoch + 1, SESSION.serial),
            frame
        }),
        Err(Error::State)
    );
    submit(&mut server, handle, 1).unwrap();
    assert_eq!(submit(&mut server, handle, 1), Err(Error::Invalid));
    assert_eq!(native.lock().unwrap().pending.len(), 1);
    server.stop(None);
    native.lock().unwrap().finish();
    server.tick().unwrap();
}

#[test]
fn closed_generation_cannot_target_its_replacement() {
    let (mut server, _) = server();
    let old = open(&mut server);
    server.request(Request::Close { handle: old }).unwrap();
    server.tick().unwrap();
    assert!(matches!(server.output.pop(), Some(Event::Closed { handle }) if handle == old));
    let new = open(&mut server);
    assert_ne!(new, old);
    assert_eq!(
        server.request(Request::Cancel {
            handle: old,
            session: SESSION.into(),
            sequence: 1
        }),
        Err(Error::NotFound)
    );
    assert!(server.entries.contains_key(&new));
}

#[test]
fn prepared_generations_cannot_claim_an_already_owned_physical_device() {
    let (mut server, _) = server();
    let active = open(&mut server);
    server
        .request(Request::Export {
            id: 2,
            registry: 1,
            storage: false,
        })
        .unwrap();
    let Event::Opened {
        result: Ok((replacement, _)),
        ..
    } = server.output.pop().unwrap()
    else {
        panic!("prepare replacement");
    };
    assert_ne!(active, replacement);
    server
        .request(Request::Claim {
            handle: replacement,
            session: SESSION.into(),
        })
        .unwrap();
    assert!(matches!(
        server.output.pop(),
        Some(Event::Claimed {
            result: Err(Error::Exhausted),
            ..
        })
    ));
    assert!(server.entries.get(&active).unwrap().active);
}
#[test]
fn worker_startup_failure_is_preserved_through_native_drain() {
    let (mut server, _) = server();
    server
        .request(Request::Shutdown {
            error: Some(Error::Denied),
        })
        .unwrap();
    assert!(server.stopping);
    assert_eq!(server.error, Some(Error::Denied));
    server.tick().unwrap();
    assert!(server.entries.is_empty());
}

#[test]
fn retired_importer_is_removed_without_polling_failed_native_state() {
    struct Retired {
        detached: bool,
    }
    impl ImporterBackend for Retired {
        fn set_waker(&mut self, _: Option<Waker>) {}
        fn attach(&mut self, _: SessionId, _: &Device) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn next_transfer(&mut self, _: SessionId, _: &Budget) -> Option<Result<Transfer>> {
            assert!(
                !self.detached,
                "native state polled after successful retirement"
            );
            None
        }
        fn next_cancellation(&mut self, _: SessionId) -> Option<u32> {
            None
        }
        fn complete(
            &mut self,
            _: SessionId,
            completion: Completion,
        ) -> std::result::Result<(), Completion> {
            Err(completion)
        }
        fn detach(&mut self, _: SessionId) -> Poll<Result<()>> {
            self.detached = true;
            Poll::Ready(Ok(()))
        }
    }
    let (mut server, _) = server();
    let (handle, _) = server
        .insert(
            model(),
            super::Backend::Import {
                backend: Box::new(Retired { detached: false }),
                pending: BTreeMap::new(),
            },
        )
        .unwrap();
    server
        .request(Request::Attach {
            handle,
            session: SESSION.into(),
        })
        .unwrap();
    server.tick().unwrap();
    assert!(matches!(
        server.output.pop(),
        Some(Event::Attached { result: Ok(()), .. })
    ));
    server
        .request(Request::Detach {
            handle,
            session: SESSION.into(),
        })
        .unwrap();
    server.tick().unwrap();
    assert!(matches!(
        server.output.pop(),
        Some(Event::Detached { result: Ok(()), .. })
    ));
    server.request(Request::Close { handle }).unwrap();
    server.tick().unwrap();
    assert!(server.entries.is_empty());
}

#[cfg(unix)]
#[test]
fn blocked_event_writer_is_released_by_supervisor_only_after_native_drain() {
    use std::{
        io::Write,
        os::unix::net::UnixStream,
        sync::{Condvar, mpsc},
        time::Duration,
    };
    struct Blocked {
        entered: mpsc::SyncSender<()>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl Write for Blocked {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            let _ = self.entered.try_send(());
            let (lock, wake) = &*self.release;
            drop(
                wake.wait_while(lock.lock().unwrap(), |released| !*released)
                    .unwrap(),
            );
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (parent, mut child) = UnixStream::pair().unwrap();
    let (entered, blocked) = mpsc::sync_channel(1);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let output = Blocked {
        entered,
        release: release.clone(),
    };
    let stop = super::Stop::default();
    let signal = stop.clone();
    let (finished, result) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        // A descendant still owns the read end after the exact child exits.
        // Termination therefore deliberately does not release the writer here.
        let mut terminated = |_| {};
        let value = super::serve_with_hook(
            Fake(Arc::default()),
            parent,
            output,
            stop,
            Some(&mut terminated),
        );
        finished.send(value).unwrap();
    });
    wire::write(&mut child, &Request::Inspect { id: 1, registry: 1 }).unwrap();
    blocked.recv_timeout(Duration::from_secs(5)).unwrap();
    signal.cancel();
    assert_eq!(
        result.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(Error::Cancelled)
    );
    let (lock, wake) = &*release;
    *lock.lock().unwrap() = true;
    wake.notify_all();
    drop(child);
    worker.join().unwrap();
}

#[cfg(unix)]
#[test]
fn actual_child_eof_waits_for_native_callback_before_returning() {
    use std::{
        os::unix::net::UnixStream,
        sync::mpsc,
        time::{Duration, Instant},
    };
    let (parent, mut child) = UnixStream::pair().unwrap();
    let native = Arc::new(Mutex::new(NativeState::default()));
    let factory = Fake(native.clone());
    let (finished, result) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let value = super::serve_with(
            factory,
            parent.try_clone().unwrap(),
            parent,
            super::Stop::default(),
        );
        finished.send(value).unwrap();
    });
    wire::write(
        &mut child,
        &Request::Export {
            id: 1,
            registry: 1,
            storage: false,
        },
    )
    .unwrap();
    let Event::Opened {
        result: Ok((handle, _)),
        ..
    } = wire::read(&mut child).unwrap()
    else {
        panic!("open");
    };
    wire::write(
        &mut child,
        &Request::Claim {
            handle,
            session: SESSION.into(),
        },
    )
    .unwrap();
    assert!(matches!(
        wire::read(&mut child).unwrap(),
        Event::Claimed { result: Ok(()), .. }
    ));
    wire::write(
        &mut child,
        &Request::Submit {
            handle,
            session: SESSION.into(),
            frame: wire::submit_bytes(&transfer(&budget(), 1)).unwrap(),
        },
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while native.lock().unwrap().pending.is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    drop(child);
    while native.lock().unwrap().cancelled.is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(result.try_recv().is_err());
    assert_eq!(native.lock().unwrap().releases, 0);
    native.lock().unwrap().finish();
    assert_eq!(
        result.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(Error::Unavailable)
    );
    worker.join().unwrap();
}
