use super::*;
use crate::operation::Operation;

/// An importer control link. A worker sends heartbeats and receives bounded events;
/// dropping it closes the link and causes the exporter to drain its device lease.
pub struct Remote {
    inventory: Vec<DeviceInfo>,
    ticket: Option<[u8; TICKET_BYTES]>,
    alive: Arc<Lease>,
    events: Arc<Mutex<std::collections::VecDeque<Event>>>,
    worker: Option<std::thread::JoinHandle<()>>,
    peer: PeerId,
}
impl Remote {
    /// Authenticate and negotiate the versioned control link.
    pub fn connect(
        stream: TcpStream,
        identity: &Identity,
        peers: &Peers,
        peer: PeerId,
    ) -> Result<Self> {
        Self::connect_until(
            stream,
            identity,
            peers,
            peer,
            &Operation::new(Instant::now() + TIMEOUT, &|| false),
        )
    }
    /// Negotiate using the caller's shared deadline and cancellation signal.
    pub fn connect_until(
        stream: TcpStream,
        identity: &Identity,
        peers: &Peers,
        peer: PeerId,
        operation: &Operation<'_>,
    ) -> Result<Self> {
        let stream =
            Stream::connect_until(stream, identity, peers, peer, Channel::Control, operation)?;
        let mut wire = Framed::new(stream)?;
        let hello = wire
            .receive_until(TIMEOUT, operation)?
            .ok_or(Error::Deadline)?;
        let Message::Hello(ticket) = Message::decode(&hello)? else {
            return Err(Error::Version);
        };
        let metadata = wire
            .receive_until(TIMEOUT, operation)?
            .ok_or(Error::Deadline)?;
        let Message::Inventory(inventory) = Message::decode(&metadata)? else {
            return Err(Error::Version);
        };
        let alive = Arc::new(Lease::new());
        let events = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let worker_alive = alive.clone();
        let worker_events = events.clone();
        let worker = std::thread::Builder::new()
            .name("knightbus-control".into())
            .spawn(move || {
                let _ = Self::heartbeat(&mut wire, &worker_alive, &worker_events);
                worker_alive.close();
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            inventory,
            ticket: Some(ticket),
            alive,
            events,
            worker: Some(worker),
            peer,
        })
    }
    fn heartbeat(
        wire: &mut Framed,
        alive: &Lease,
        events: &Mutex<std::collections::VecDeque<Event>>,
    ) -> Result<()> {
        let mut sequence = 0u64;
        let mut acknowledged = 0u64;
        let mut event_sequence = 0u64;
        let mut sent = Instant::now()
            .checked_sub(HEARTBEAT)
            .unwrap_or_else(Instant::now);
        loop {
            alive.check()?;
            if sent.elapsed() >= HEARTBEAT {
                sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
                wire.send_until(
                    &Message::Ping(sequence).encode()?,
                    &Operation::new(Instant::now() + TIMEOUT, &|| alive.check().is_err()),
                )?;
                sent = Instant::now();
            }
            if let Some(frame) = wire.receive_until(
                HOUSEKEEPING,
                &Operation::new(Instant::now() + TIMEOUT, &|| alive.check().is_err()),
            )? {
                match Message::decode(&frame)? {
                    Message::Pong(pong) => {
                        if pong != acknowledged.checked_add(1).ok_or(Error::Exhausted)?
                            || pong > sequence
                        {
                            return Err(Error::Invalid);
                        }
                        acknowledged = pong;
                        alive.renew()?;
                    }
                    Message::Event(event) => {
                        if event.sequence <= event_sequence {
                            return Err(Error::Invalid);
                        }
                        event_sequence = event.sequence;
                        Self::push_event(events, event)?;
                    }
                    _ => return Err(Error::Invalid),
                }
            }
        }
    }
    pub(super) fn push_event(
        events: &Mutex<std::collections::VecDeque<Event>>,
        event: Event,
    ) -> Result<()> {
        let mut queue = events.lock().map_err(|_| Error::Internal)?;
        if queue.len() >= MAX_EVENTS {
            queue.clear();
            queue.push_back(Event {
                kind: EventKind::Resync,
                sequence: event.sequence,
                session: None,
            });
        } else {
            queue.push_back(event);
        }
        Ok(())
    }
    /// Grant-filtered display metadata captured during this authenticated handshake.
    pub fn inventory(&self) -> &[DeviceInfo] {
        &self.inventory
    }
    /// Bind one new USB stream to this link using its one-use capability.
    pub fn usb(&mut self, stream: TcpStream, identity: &Identity, peers: &Peers) -> Result<Stream> {
        self.usb_until(
            stream,
            identity,
            peers,
            &Operation::new(Instant::now() + TIMEOUT, &|| false),
        )
    }
    /// Bind USB within the same operation as control negotiation and bootstrap.
    pub fn usb_until(
        &mut self,
        stream: TcpStream,
        identity: &Identity,
        peers: &Peers,
        operation: &Operation<'_>,
    ) -> Result<Stream> {
        self.alive.check()?;
        let ticket = self.ticket.take().ok_or(Error::State)?;
        let stream =
            Stream::connect_until(stream, identity, peers, self.peer, Channel::Usb, operation)?;
        let mut wire = Framed::new(stream)?;
        wire.send_until(&ticket, operation)?;
        wire.into_stream()
    }
    /// Fail promptly if the authenticated control link has stopped making progress.
    pub fn check(&self) -> Result<()> {
        self.alive.check()
    }
    /// Take the next exporter-originated notification; overflow requests a resnapshot.
    pub fn event(&self) -> Option<Event> {
        self.events.lock().ok()?.pop_front()
    }
}
impl Drop for Remote {
    fn drop(&mut self) {
        self.alive.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
