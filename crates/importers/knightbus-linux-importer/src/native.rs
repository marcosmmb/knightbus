//! Private loopback USB/IP channel to Linux vhci_hcd. No forwarding executable.
mod provider;
use crate::{CAPABILITIES, MAX_ISO, MAX_QUEUED, MAX_TRANSFER, SLOTS, ports};
use knightbus_core::{
    Budget, Completion, DecodedMessage, DescriptorSet, Error, IncomingDecoder, Result,
    ThreadSignal,
    importer::{Driver, PendingRequest, Request, Signal, Snapshot},
    topology::{self as usb, Topology},
    usbip::{self, Direction, Message, SubmitHeader},
};
pub use provider::Provider;
use std::{
    collections::VecDeque,
    fs,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::fd::AsRawFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Linux 6.8 controller ABI. The module must be loaded explicitly by the operator.
pub const CONTROLLER: &str = "/sys/devices/platform/vhci_hcd.0";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const RETIRE_INTERVAL: Duration = Duration::from_millis(10);
const WRITE_RETRY: Duration = Duration::from_millis(1);
const MAX_IO_STEPS: usize = 128;
const SOCKET_EVENT: mio::Token = mio::Token(0);
const STOP_EVENT: mio::Token = mio::Token(1);
const EVENT_CAPACITY: usize = 8;
// Kernel buffer-management hints have no meaning for independently owned user buffers.
const URB_NO_TRANSFER_DMA_MAP: u32 = 0x0004;
const URB_NO_FSBR: u32 = 0x0020;
const URB_NO_INTERRUPT: u32 = 0x0080;
const URB_FREE_BUFFER: u32 = 0x0100;
const HOST_BUFFER_FLAGS: u32 =
    URB_NO_TRANSFER_DMA_MAP | URB_NO_FSBR | URB_NO_INTERRUPT | URB_FREE_BUFFER;
const LIMITS: usbip::Limits = usbip::Limits {
    frame_bytes: MAX_TRANSFER + usbip::TRANSFER_HEADER_LEN + MAX_ISO * usbip::ISO_PACKET_BYTES,
    transfer_bytes: MAX_TRANSFER,
    devices: 0,
    iso_packets: MAX_ISO,
};

fn io_error(error: std::io::Error) -> Error {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => Error::Denied,
        std::io::ErrorKind::NotFound => Error::NotFound,
        std::io::ErrorKind::TimedOut => Error::Deadline,
        _ => Error::Unavailable,
    }
}
fn status() -> Result<Vec<ports::Port>> {
    let mut text = String::new();
    fs::File::open(Path::new(CONTROLLER).join("status"))
        .map_err(io_error)?
        .take((ports::MAX_STATUS_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(io_error)?;
    ports::parse(&text)
}
/// Whether the operator has loaded the supported vhci_hcd sysfs interface.
pub fn available() -> Result<bool> {
    match status() {
        Ok(_) => Ok(true),
        Err(Error::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}
struct Slot {
    message: DecodedMessage,
    delivered: bool,
    unlink: Option<u32>,
}
impl Slot {
    fn submit(&self) -> &usbip::Submit {
        match self.message.message() {
            Message::Submit(s) => s,
            _ => unreachable!(),
        }
    }
}
struct Watcher {
    stop: Arc<AtomicBool>,
    wake: mio::Waker,
    worker: Option<JoinHandle<()>>,
}
impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
/// An attachment-scoped kernel channel. Every request uses the shared native worker.
pub struct Controller {
    budget: Budget,
    // Independent kernel-channel identity, never the remote device's authority.
    local_id: u32,
    socket: Option<TcpStream>,
    port: Option<u32>,
    topology: Option<Topology>,
    decoder: IncomingDecoder,
    waiting: VecDeque<DecodedMessage>,
    slots: [Option<Slot>; SLOTS],
    watcher: Option<Watcher>,
    wake: Option<Arc<ThreadSignal>>,
}
impl Controller {
    /// Create an idle controller; it opens no USB attachment until `attach`.
    pub fn new(budget: &Budget) -> Result<Self> {
        let mut identity = [0; std::mem::size_of::<u32>()];
        getrandom::getrandom(&mut identity).map_err(|_| Error::Unavailable)?;
        Ok(Self {
            budget: budget.clone(),
            local_id: u32::from_ne_bytes(identity).max(1),
            socket: None,
            port: None,
            topology: None,
            decoder: budget.decoder(usbip::Context::Requests, LIMITS)?,
            waiting: VecDeque::with_capacity(MAX_QUEUED),
            slots: std::array::from_fn(|_| None),
            watcher: None,
            wake: None,
        })
    }
    fn send<'a>(&mut self, frame: impl Into<usbip::Frame<'a>>) -> Result<()> {
        let bytes = self
            .budget
            .encode(frame, LIMITS)
            .map_err(|_| Error::Exhausted)?;
        let socket = self.socket.as_mut().ok_or(Error::State)?;
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut remaining = bytes.as_slice();
        while !remaining.is_empty() {
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            match socket.write(remaining) {
                Ok(0) => return Err(Error::Unavailable),
                Ok(n) => remaining = &remaining[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(WRITE_RETRY)
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(e)),
            }
        }
        Ok(())
    }
    fn unlink_reply(&mut self, sequence: u32, cancelled: bool) -> Result<()> {
        self.send(&Message::ReturnUnlink {
            seqnum: sequence,
            status: if cancelled {
                usbip::status::CONNECTION_RESET
            } else {
                0
            },
        })
    }
    fn receive(&mut self) -> Result<()> {
        for step in 0..MAX_IO_STEPS {
            if self.waiting.len() == MAX_QUEUED {
                break;
            }
            let socket = self.socket.as_mut().ok_or(Error::State)?;
            let result = self
                .decoder
                .read_with(LIMITS.frame_bytes, |bytes| socket.read(bytes));
            match result {
                Ok((_, Some(message))) => {
                    self.decoder = self.budget.decoder(usbip::Context::Requests, LIMITS)?;
                    self.accept(message)?;
                }
                Ok((0, None)) => return Err(Error::Unavailable),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(e)),
            }
            // Mio notifications are edge-triggered. Yielding a full batch must
            // schedule another turn even when no further socket edge arrives.
            if step + 1 == MAX_IO_STEPS
                && let Some(wake) = &self.wake
            {
                wake.notify();
            }
        }
        self.promote()
    }
    fn accept(&mut self, message: DecodedMessage) -> Result<()> {
        match message.message() {
            Message::Submit(s) => {
                if s.device_id != self.local_id
                    || self.waiting.iter().any(
                        |m| matches!(m.message(), Message::Submit(old) if old.seqnum == s.seqnum),
                    )
                    || self
                        .slots
                        .iter()
                        .flatten()
                        .any(|old| old.submit().seqnum == s.seqnum)
                {
                    return Err(Error::Invalid);
                }
                self.waiting.push_back(message);
            }
            Message::Unlink {
                seqnum,
                device_id,
                target_seqnum,
            } => {
                if *device_id != self.local_id {
                    return Err(Error::Invalid);
                }
                let sequence = *seqnum;
                if let Some(index) = self.waiting.iter().position(
                    |m| matches!(m.message(), Message::Submit(s) if s.seqnum == *target_seqnum),
                ) {
                    self.waiting.remove(index);
                    self.unlink_reply(sequence, true)?;
                } else if let Some(index) = self.slots.iter().position(|s| {
                    s.as_ref()
                        .is_some_and(|s| s.submit().seqnum == *target_seqnum)
                }) {
                    let slot = self.slots[index].as_mut().ok_or(Error::Internal)?;
                    if slot.unlink.is_some() {
                        return Err(Error::Invalid);
                    }
                    if slot.delivered {
                        slot.unlink = Some(sequence);
                    } else {
                        self.slots[index] = None;
                        self.unlink_reply(sequence, true)?;
                    }
                } else {
                    self.unlink_reply(sequence, false)?;
                }
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
    fn eligible(&self, mask: u32) -> Option<usize> {
        self.slots.iter().enumerate().position(|(i, slot)| {
            mask & (1 << i) != 0
                && slot
                    .as_ref()
                    .is_some_and(|slot| !slot.delivered && slot.unlink.is_none())
        })
    }
    fn promote(&mut self) -> Result<()> {
        let topology = self.topology.as_ref().ok_or(Error::State)?;
        let mut index = 0;
        let mut blocked = [false; usb::ENDPOINT_DIRECTION_SLOTS];
        while index < self.waiting.len() {
            let Message::Submit(s) = self.waiting[index].message() else {
                return Err(Error::Invalid);
            };
            let endpoint = s.endpoint as u8
                | if s.direction == Direction::In {
                    usb::DIRECTION_IN
                } else {
                    0
                };
            let slot = endpoint_slot(topology, endpoint)?;
            let pipe = usize::from(s.endpoint as u8)
                + if s.endpoint != 0 && s.direction == Direction::In {
                    usb::IN_ENDPOINT_BIT_OFFSET as usize
                } else {
                    0
                };
            let candidate = if self.slots[slot].is_none() {
                Some(slot)
            } else if !s.iso_packets.is_empty() {
                (topology.endpoints.iter().flatten().count() + 1..SLOTS)
                    .find(|i| self.slots[*i].is_none())
            } else {
                None
            };
            if let Some(slot) = candidate.filter(|_| !blocked[pipe]) {
                self.slots[slot] = Some(Slot {
                    message: self.waiting.remove(index).ok_or(Error::Internal)?,
                    delivered: false,
                    unlink: None,
                });
            } else {
                blocked[pipe] = true;
                index += 1;
            }
        }
        Ok(())
    }
}
fn endpoint_slot(topology: &Topology, address: u8) -> Result<usize> {
    if address & usb::ENDPOINT_NUMBER_MASK == 0 {
        return Ok(0);
    }
    topology
        .endpoints
        .iter()
        .flatten()
        .position(|e| e.address == address)
        .map(|i| i + 1)
        .ok_or(Error::Invalid)
}
impl Driver for Controller {
    const CAPABILITIES: knightbus_core::Capabilities = CAPABILITIES;
    type Signal = ThreadSignal;
    const NATIVE_BYTES: usize =
        std::mem::size_of::<Self>() + MAX_QUEUED * std::mem::size_of::<DecodedMessage>();
    const SCRATCH_BYTES: usize = MAX_TRANSFER;
    fn attach(&mut self, descriptors: &DescriptorSet, _: &Budget) -> Result<()> {
        if self.socket.is_some() {
            return Err(Error::State);
        }
        CAPABILITIES.descriptors(descriptors)?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(io_error)?;
        let kernel =
            TcpStream::connect_timeout(&listener.local_addr().map_err(io_error)?, IO_TIMEOUT)
                .map_err(io_error)?;
        let (socket, peer) = listener.accept().map_err(io_error)?;
        // Reject any process that raced our private connection; it never reaches vhci.
        if peer != kernel.local_addr().map_err(io_error)? {
            return Err(Error::Denied);
        }
        socket.set_nodelay(true).map_err(io_error)?;
        kernel.set_nodelay(true).map_err(io_error)?;
        socket.set_nonblocking(true).map_err(io_error)?;
        let ports = status()?;
        let mut failure = Error::Exhausted;
        for port in ports::available(&ports, descriptors.speed()) {
            let command = format!(
                "{} {} {} {}",
                port.number,
                kernel.as_raw_fd(),
                self.local_id,
                descriptors.speed() as u32
            );
            // Kernel attachment atomically claims a free port. A competing attach
            // can only make this write fail; no occupied port is detached or reused.
            match fs::write(Path::new(CONTROLLER).join("attach"), command) {
                Ok(()) => {
                    self.port = Some(port.number);
                    break;
                }
                Err(e) => {
                    failure = io_error(e);
                    if failure == Error::Denied {
                        break;
                    }
                }
            }
        }
        if self.port.is_none() {
            return Err(failure);
        }
        self.topology = Some(*descriptors.topology());
        self.socket = Some(socket);
        Ok(())
    }
    fn notifications(&mut self, wake: Arc<ThreadSignal>) -> Result<()> {
        let mut socket = mio::net::TcpStream::from_std(
            self.socket
                .as_ref()
                .ok_or(Error::State)?
                .try_clone()
                .map_err(io_error)?,
        );
        let mut poll = mio::Poll::new().map_err(io_error)?;
        poll.registry()
            .register(&mut socket, SOCKET_EVENT, mio::Interest::READABLE)
            .map_err(io_error)?;
        let stopper = mio::Waker::new(poll.registry(), STOP_EVENT).map_err(io_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let signal = wake.clone();
        let worker = std::thread::Builder::new()
            .name("linux-vhci-events".into())
            .spawn(move || {
                let _socket = socket;
                let mut events = mio::Events::with_capacity(EVENT_CAPACITY);
                while !stopped.load(Ordering::Acquire) {
                    match poll.poll(&mut events, None) {
                        Ok(()) => signal.notify(),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => {
                            signal.notify();
                            break;
                        }
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        self.watcher = Some(Watcher {
            stop,
            wake: stopper,
            worker: Some(worker),
        });
        self.wake = Some(wake.clone());
        wake.notify();
        Ok(())
    }
    fn snapshot(&mut self) -> Result<Snapshot> {
        self.receive()?;
        let mut snapshot = Snapshot {
            live: 0,
            tokens: [0; SLOTS],
        };
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(s) = s
                && s.unlink.is_none()
            {
                snapshot.live |= 1 << i;
                snapshot.tokens[i] = u64::from(s.submit().seqnum);
            }
        }
        Ok(snapshot)
    }
    fn pending(&mut self, mask: u32, _: &Topology) -> Result<Option<PendingRequest>> {
        Ok(self.eligible(mask).map(|index| {
            let submit = self.slots[index].as_ref().unwrap().submit();
            PendingRequest {
                token: Some(u64::from(submit.seqnum)),
                bytes: submit.transfer_buffer_length as usize,
                packets: submit.iso_packets.len(),
            }
        }))
    }
    fn fetch<'a>(
        &'a mut self,
        mask: u32,
        _: &Topology,
        _: &'a mut [u8],
    ) -> Result<Option<Request<'a>>> {
        let Some(index) = self.eligible(mask) else {
            return Ok(None);
        };
        let slot = self.slots[index].as_mut().ok_or(Error::Internal)?;
        slot.delivered = true;
        let s = slot.submit();
        Ok(Some(Request {
            slot: index,
            token: u64::from(s.seqnum),
            endpoint: s.endpoint as u8
                | if s.endpoint != 0 && s.direction == Direction::In {
                    usb::DIRECTION_IN
                } else {
                    0
                },
            length: s.transfer_buffer_length,
            setup: s.setup,
            payload: &s.data,
            packets: &s.iso_packets,
            flags: s.transfer_flags & !HOST_BUFFER_FLAGS,
            start_frame: if s.transfer_flags & usbip::ISO_ASAP != 0 {
                0
            } else {
                s.start_frame
            },
        }))
    }
    fn complete(&mut self, token: u64, completion: &Completion, scratch: &mut [u8]) -> Result<()> {
        let index = self
            .slots
            .iter()
            .position(|s| {
                s.as_ref()
                    .is_some_and(|s| u64::from(s.submit().seqnum) == token)
            })
            .ok_or(Error::Invalid)?;
        let slot = self.slots[index].take().ok_or(Error::Internal)?;
        if let Some(sequence) = slot.unlink {
            self.unlink_reply(sequence, true)?;
        } else {
            let request: usbip::ReplyContext = (&SubmitHeader::from(slot.submit())).into();
            let count = if request.direction == Direction::In {
                completion.actual_length as usize
            } else {
                0
            };
            let data = scratch.get_mut(..count).ok_or(Error::Invalid)?;
            completion.copy_payload(data)?;
            self.send(usbip::Frame::ReturnSubmit {
                header: usbip::ReturnHeader {
                    request,
                    status: completion.status,
                    actual_length: completion.actual_length,
                    start_frame: completion.start_frame,
                    number_of_packets: request.number_of_packets,
                    error_count: completion
                        .transfer
                        .packets()
                        .iter()
                        .filter(|p| p.status != 0)
                        .count() as u32,
                },
                data,
                packets: completion.transfer.packets(),
            })?;
        }
        if let Some(wake) = &self.wake {
            wake.notify();
        }
        Ok(())
    }
    fn detach(&mut self) -> Result<()> {
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.watcher.take();
        self.waiting.clear();
        self.slots.fill_with(|| None);
        let Some(port) = self.port else {
            return Ok(());
        };
        // Closing only our channel initiates native retirement. Never write a
        // bare port number to detach: another client could already have reused it.
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            match status() {
                Ok(ports)
                    if ports.iter().any(|p| {
                        p.number == port
                            && (p.state == ports::State::Empty
                                || (p.state == ports::State::Used && p.device != self.local_id))
                    }) =>
                {
                    self.port = None;
                    return Ok(());
                }
                Err(Error::NotFound) => {
                    self.port = None;
                    return Ok(());
                }
                _ if Instant::now() >= deadline => return Err(Error::Cleanup),
                _ => std::thread::sleep(RETIRE_INTERVAL),
            }
        }
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCAL_DEVICE_ID: u32 = 1;
    const TEST_TIMEOUT: Duration = Duration::from_secs(3);
    fn fixture() -> (Controller, TcpStream, Budget) {
        let budget = Budget::new(knightbus_core::ResourceLimits {
            bytes: 32 * MAX_TRANSFER,
            requests: MAX_QUEUED,
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        let descriptor = [18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 0, 0, 0, 1];
        let configuration = [
            9, 2, 32, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 0xff, 0, 0, 0, 7, 5, 0x81, 2, 64, 0, 0,
            7, 5, 0x82, 3, 8, 0, 10,
        ];
        let topology = usb::validate(&descriptor, &configuration, usb::Speed::Full).unwrap();
        let mut controller = Controller::new(&budget).unwrap();
        controller.local_id = LOCAL_DEVICE_ID;
        controller.socket = Some(socket);
        controller.topology = Some(topology);
        controller
            .notifications(Arc::new(ThreadSignal::new(&budget).unwrap()))
            .unwrap();
        (controller, peer, budget)
    }
    fn submit(sequence: u32, endpoint: u32) -> Message {
        Message::Submit(
            SubmitHeader {
                seqnum: sequence,
                device_id: LOCAL_DEVICE_ID,
                direction: Direction::In,
                endpoint,
                transfer_flags: usbip::DIR_IN,
                transfer_buffer_length: 8,
                start_frame: 0,
                number_of_packets: 0,
                interval: 0,
                setup: [0; usb::SETUP_SIZE],
            }
            .with_payload(Vec::new(), Vec::new()),
        )
    }
    fn send(peer: &mut TcpStream, message: &Message) {
        usbip::write_message(peer, message, LIMITS, &mut |_| Ok(())).unwrap();
    }
    fn until(controller: &mut Controller, predicate: impl Fn(&Snapshot) -> bool) -> Snapshot {
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            let snapshot = controller.snapshot().unwrap();
            if predicate(&snapshot) {
                return snapshot;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    fn done(budget: &Budget) -> Completion {
        let Message::Submit(submit) = submit(999, 1) else {
            unreachable!()
        };
        let transfer = knightbus_core::Transfer::new(budget, (&submit).into(), &[]).unwrap();
        Completion {
            transfer,
            status: 0,
            actual_length: 0,
            start_frame: 0,
        }
    }
    #[test]
    fn admission_uses_exact_eligible_request_without_consuming_it() {
        let (mut controller, mut peer, _) = fixture();
        send(&mut peer, &submit(11, 1));
        send(&mut peer, &submit(12, 2));
        until(&mut controller, |s| s.tokens[2] == 12);
        let topology = controller.topology.unwrap();
        let mask = 1 << 2;
        for _ in 0..2 {
            let pending = controller.pending(mask, &topology).unwrap().unwrap();
            assert_eq!(pending.token, Some(12));
            assert_eq!(pending.bytes, 8);
            assert_eq!(pending.packets, 0);
        }
        let request = controller.fetch(mask, &topology, &mut []).unwrap().unwrap();
        assert_eq!(request.token, 12);
        assert_eq!(request.length, 8);
        assert!(controller.pending(mask, &topology).unwrap().is_none());
        assert_eq!(
            controller
                .pending(1 << 1, &topology)
                .unwrap()
                .unwrap()
                .token,
            Some(11)
        );
        controller.slots[1].as_mut().unwrap().unlink = Some(13);
        assert!(controller.pending(1 << 1, &topology).unwrap().is_none());
        assert!(controller.pending(0, &topology).unwrap().is_none());
    }
    #[test]
    fn fragmented_requests_cancel_only_after_remote_retirement() {
        let (mut controller, mut peer, budget) = fixture();
        let bytes = budget.encode(&submit(41, 1), LIMITS).unwrap();
        let split = usbip::TRANSFER_HEADER_LEN / 2;
        peer.write_all(&bytes.as_slice()[..split]).unwrap();
        assert_eq!(controller.snapshot().unwrap().live, 0);
        peer.write_all(&bytes.as_slice()[split..]).unwrap();
        let snapshot = until(&mut controller, |s| s.tokens[1] == 41);
        let topology = controller.topology.unwrap();
        let request = controller
            .fetch(snapshot.live as u32, &topology, &mut [])
            .unwrap()
            .unwrap();
        assert_eq!(request.token, 41);
        send(
            &mut peer,
            &Message::Unlink {
                seqnum: 42,
                device_id: LOCAL_DEVICE_ID,
                target_seqnum: 41,
            },
        );
        until(&mut controller, |s| s.live == 0);
        assert!(
            controller.slots[1].is_some(),
            "cancel does not release a delivered owner"
        );
        controller.complete(41, &done(&budget), &mut []).unwrap();
        assert_eq!(
            usbip::read_message(
                &mut peer,
                usbip::Context::Replies(None),
                LIMITS,
                &mut |_| Ok(())
            )
            .unwrap(),
            Some(Message::ReturnUnlink {
                seqnum: 42,
                status: usbip::status::CONNECTION_RESET
            })
        );
        assert!(controller.slots[1].is_none());
        controller.detach().unwrap();
        drop(controller);
        drop(bytes);
        assert_eq!(budget.usage().bytes, 0);
    }
    #[test]
    fn independent_endpoints_progress_while_same_endpoint_waits() {
        let (mut controller, mut peer, budget) = fixture();
        send(&mut peer, &submit(1, 1));
        send(&mut peer, &submit(2, 1));
        send(&mut peer, &submit(3, 2));
        until(&mut controller, |s| s.tokens[1] == 1 && s.tokens[2] == 3);
        assert_eq!(controller.waiting.len(), 1);
        controller.complete(1, &done(&budget), &mut []).unwrap();
        until(&mut controller, |s| s.tokens[1] == 2);
        let Message::Submit(original) = submit(1, 1) else {
            unreachable!()
        };
        let reply = usbip::read_message(
            &mut peer,
            usbip::Context::Replies(Some((&original).into())),
            LIMITS,
            &mut |_| Ok(()),
        )
        .unwrap();
        assert!(matches!(reply, Some(Message::ReturnSubmit(reply)) if reply.request.seqnum == 1));
        controller.detach().unwrap();
        drop(controller);
        assert_eq!(budget.usage().bytes, 0);
    }
    #[test]
    fn duplicate_sequences_fail_closed_and_queued_unlink_does_not_cancel_another_endpoint() {
        let (mut controller, mut peer, _) = fixture();
        send(&mut peer, &submit(1, 1));
        send(&mut peer, &submit(2, 1));
        send(&mut peer, &submit(3, 2));
        until(&mut controller, |s| s.tokens[2] == 3);
        send(
            &mut peer,
            &Message::Unlink {
                seqnum: 4,
                device_id: LOCAL_DEVICE_ID,
                target_seqnum: 2,
            },
        );
        let deadline = Instant::now() + TEST_TIMEOUT;
        while !controller.waiting.is_empty() {
            controller.snapshot().unwrap();
            assert!(Instant::now() < deadline);
        }
        assert_eq!(controller.slots[2].as_ref().unwrap().submit().seqnum, 3);
        send(&mut peer, &submit(3, 1));
        loop {
            if let Err(error) = controller.snapshot() {
                assert_eq!(error, Error::Invalid);
                break;
            }
            assert!(Instant::now() < deadline);
        }
    }
}
