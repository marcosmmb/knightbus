use super::*;
use std::io::Read;
use std::net::TcpListener;
use std::net::TcpStream;
const CAPS: knightbus_core::Capabilities = knightbus_core::Capabilities {
    transfer_bytes: 1024 * 1024,
    requests: 31,
    iso_packets: 0,
    speeds: 0b1101110,
    descriptor_bytes: 65535,
    configurations: 1,
    remote_wakeup: false,
};

fn test_device(budget: &Budget) -> ImportedDevice {
    let key = DeviceKey {
        id: DeviceId(1),
        generation: 1,
    };
    ImportedDevice {
        device: Device {
            key,
            wire: usbip::Device {
                path: usbip::WireString::new(b"original-test").unwrap(),
                bus_id: key.id.bus_id(),
                bus_number: 1,
                device_number: 1,
                speed: 2,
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
            configurations: vec![knightbus_core::Configuration {
                value: 1,
                interfaces: vec![knightbus_core::Interface {
                    number: 0,
                    alternate: 0,
                    class: usbip::Interface {
                        class: 0xff,
                        subclass: 0,
                        protocol: 0,
                    },
                    endpoints: vec![
                        knightbus_core::Endpoint {
                            address: 0x81,
                            kind: knightbus_core::TransferKind::Interrupt,
                            max_packet_size: 64,
                            service_bytes: 64,
                            interval: 8,
                            allowed_flags: 0,
                        },
                        knightbus_core::Endpoint {
                            address: 1,
                            kind: knightbus_core::TransferKind::Bulk,
                            max_packet_size: 64,
                            service_bytes: 64,
                            interval: 0,
                            allowed_flags: 0,
                        },
                    ],
                }],
            }],
        },
        _storage: budget.reserve_memory(0).unwrap(),
    }
}
fn test_header(seqnum: u32, direction: Direction, length: u32) -> SubmitHeader {
    SubmitHeader {
        seqnum,
        device_id: 0x10001,
        direction,
        endpoint: 1,
        transfer_flags: 0,
        transfer_buffer_length: length,
        start_frame: 0,
        number_of_packets: 0,
        interval: 0,
        setup: [0; 8],
    }
}

#[test]
fn cancellation_precedes_continuously_ready_submissions() {
    struct Native {
        delivered: std::sync::Arc<std::sync::atomic::AtomicU32>,
        canceled: bool,
    }
    impl ImporterBackend for Native {
        fn set_waker(&mut self, waker: Option<std::task::Waker>) {
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        fn attach(&mut self, _: SessionId, _: &Device) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn next_transfer(&mut self, _: SessionId, budget: &Budget) -> Option<Result<Transfer>> {
            let sequence = self
                .delivered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            Some(Transfer::new(
                budget,
                test_header(sequence, Direction::Out, 0),
                &[],
            ))
        }
        fn next_cancellation(&mut self, _: SessionId) -> Option<u32> {
            if self.delivered.load(std::sync::atomic::Ordering::SeqCst) == 0 || self.canceled {
                return None;
            }
            self.canceled = true;
            Some(1)
        }
        fn complete(&mut self, _: SessionId, _: Completion) -> std::result::Result<(), Completion> {
            Ok(())
        }
        fn detach(&mut self, _: SessionId) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let budget = Budget::new(knightbus_core::ResourceLimits {
        bytes: 1024 * 1024,
        requests: 32,
    });
    let wire = Wire::new(
        crate::Stream::insecure_loopback(stream).unwrap(),
        budget.clone(),
        Duration::from_secs(2),
        CAPS,
    )
    .unwrap();
    let delivered = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let mut f = Forwarder::new(
        Native {
            delivered: delivered.clone(),
            canceled: false,
        },
        wire,
        test_device(&budget),
        SessionId {
            epoch: 1,
            serial: 1,
        },
    )
    .unwrap();
    assert!(f.tick().is_pending());
    assert!(!f.idle, "submitting work must not add a timer delay");
    let Some(Message::Submit(first)) =
        usbip::read_message(&mut peer, Context::Requests, LIMITS, &mut |_| Ok(())).unwrap()
    else {
        panic!("first SUBMIT")
    };
    assert!(f.tick().is_pending());
    assert!(!f.idle, "cancellation is active work");
    let Some(Message::Unlink { target_seqnum, .. }) =
        usbip::read_message(&mut peer, Context::Requests, LIMITS, &mut |_| Ok(())).unwrap()
    else {
        panic!("cancellation was starved by a new SUBMIT")
    };
    assert_eq!(target_seqnum, first.seqnum);
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::SeqCst),
        SLOTS as u32,
        "the next batch stays bounded after cancellation takes the first output slot"
    );
    f.disconnect();
    assert_eq!(f.tick(), Poll::Ready(Ok(())));
    drop(f);
    assert_eq!(budget.usage().bytes, 0);
    assert_eq!(budget.usage().requests, 0);
}

#[test]
fn cancellation_races_keep_original_owner_until_remote_retirement() {
    use std::sync::{Arc, Mutex};
    struct Native {
        delivered: bool,
        canceled: Arc<std::sync::atomic::AtomicBool>,
        results: Arc<Mutex<Vec<(i32, u32)>>>,
    }
    impl ImporterBackend for Native {
        fn set_waker(&mut self, waker: Option<std::task::Waker>) {
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        fn attach(&mut self, _: SessionId, _: &Device) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn next_transfer(&mut self, _: SessionId, budget: &Budget) -> Option<Result<Transfer>> {
            if self.delivered {
                return None;
            }
            self.delivered = true;
            Some(Transfer::new(
                budget,
                SubmitHeader {
                    seqnum: 71,
                    device_id: 0x10001,
                    direction: Direction::In,
                    endpoint: 1,
                    transfer_flags: 0,
                    transfer_buffer_length: 8,
                    start_frame: 0,
                    number_of_packets: 0,
                    interval: 8,
                    setup: [0; 8],
                },
                &[],
            ))
        }
        fn next_cancellation(&mut self, _: SessionId) -> Option<u32> {
            if !self.delivered || self.canceled.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            self.canceled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Some(71)
        }
        fn complete(
            &mut self,
            _: SessionId,
            completion: Completion,
        ) -> std::result::Result<(), Completion> {
            assert_eq!(completion.transfer.header().seqnum, 71);
            if completion.status == 0 {
                assert_eq!(&completion.transfer.buffer()[..4], &[6; 4]);
            }
            self.results
                .lock()
                .unwrap()
                .push((completion.status, completion.actual_length));
            Ok(())
        }
        fn detach(&mut self, _: SessionId) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for order in 0..5 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let server = std::thread::spawn(move || {
            let Some(Message::Submit(request)) =
                usbip::read_message(&mut peer, Context::Requests, LIMITS, &mut |_| Ok(())).unwrap()
            else {
                panic!("submit")
            };
            let Some(Message::Unlink {
                seqnum,
                target_seqnum,
                ..
            }) =
                usbip::read_message(&mut peer, Context::Requests, LIMITS, &mut |_| Ok(())).unwrap()
            else {
                panic!("unlink")
            };
            assert_eq!(request.seqnum, 6);
            assert_eq!(target_seqnum, request.seqnum);
            if order == 4 {
                // Peer ignores cancellation; the client must close.
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                return;
            }
            let reply = Message::ReturnSubmit(usbip::ReturnSubmit {
                request: (&request).into(),
                status: 0,
                actual_length: 4,
                start_frame: 0,
                number_of_packets: 0,
                error_count: 0,
                data: vec![6; 4],
                iso_packets: vec![],
            });
            let unlink = Message::ReturnUnlink {
                seqnum,
                status: if order == 0 { -104 } else { 0 },
            };
            if order == 1 {
                usbip::write_message(&mut peer, &reply, LIMITS, &mut |_| Ok(())).unwrap();
            }
            usbip::write_message(&mut peer, &unlink, LIMITS, &mut |_| Ok(())).unwrap();
            if order >= 2 {
                usbip::write_message(&mut peer, &reply, LIMITS, &mut |_| Ok(())).unwrap();
            }
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        });
        let budget = Budget::new(knightbus_core::ResourceLimits {
            bytes: 1024 * 1024,
            requests: 4,
        });
        let device = test_device(&budget);
        let results = Arc::new(Mutex::new(vec![]));
        let canceled = Arc::new(std::sync::atomic::AtomicBool::new(order >= 3));
        let native = Native {
            delivered: false,
            canceled: canceled.clone(),
            results: results.clone(),
        };
        let timeout = Duration::from_secs(2);
        let wire = Wire::new(
            crate::Stream::insecure_loopback(stream).unwrap(),
            budget.clone(),
            timeout,
            CAPS,
        )
        .unwrap();
        let mut forwarder = Forwarder::new(
            native,
            wire,
            device,
            SessionId {
                epoch: 1,
                serial: 1,
            },
        )
        .unwrap();
        if order >= 3 {
            assert!(forwarder.tick().is_pending());
            forwarder.pending[0].as_mut().unwrap().started =
                Instant::now() - Duration::from_secs(20);
            assert!(
                forwarder.tick().is_pending(),
                "an idle native read is not a slow frame"
            );
            assert!(forwarder.idle, "idle requests must not busy-spin");
            canceled.store(false, std::sync::atomic::Ordering::SeqCst);
            if order == 4 {
                assert!(forwarder.tick().is_pending());
                let pending = forwarder.pending[0].as_mut().unwrap();
                assert!(pending.cancel_started.unwrap().elapsed() < timeout);
                pending.cancel_started = Some(Instant::now() - Duration::from_secs(20));
                assert!(matches!(
                    forwarder.tick(),
                    Poll::Ready(Err(Error::Deadline))
                ));
                drop(forwarder);
                server.join().unwrap();
                assert_eq!(budget.usage().bytes, 0);
                assert_eq!(budget.usage().requests, 0);
                continue;
            }
        }
        let deadline = Instant::now() + timeout;
        loop {
            assert!(Instant::now() < deadline);
            assert!(forwarder.tick().is_pending());
            if !results.lock().unwrap().is_empty() && forwarder.pending.iter().all(Option::is_none)
            {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            *results.lock().unwrap(),
            vec![if order == 0 { (-104, 0) } else { (0, 4) }]
        );
        forwarder.disconnect();
        assert!(matches!(forwarder.tick(), Poll::Ready(Ok(()))));
        drop(forwarder);
        server.join().unwrap();
        assert_eq!(budget.usage().bytes, 0);
        assert_eq!(budget.usage().requests, 0);
    }
}
