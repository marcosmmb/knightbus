//! Shared USB/IP serving and native cleanup. Secure hosts bind TLS identity and
//! control liveness before forwarding; raw serving is an explicit compatibility path.
#![forbid(unsafe_code)]
use knightbus_core::{
    usbip::{Context, Direction, Frame, Limits, Message, ReturnHeader, TRANSFER_HEADER_LEN},
    *,
};
use std::time::{Duration, Instant};

const MAX_TRANSFER_BYTES: usize = 1024 * 1024;
const MAX_ISO_PACKETS: usize = 1024;
const LIMITS: Limits = Limits {
    frame_bytes: MAX_TRANSFER_BYTES
        + TRANSFER_HEADER_LEN
        + MAX_ISO_PACKETS * usbip::ISO_PACKET_BYTES,
    transfer_bytes: MAX_TRANSFER_BYTES,
    devices: 256,
    iso_packets: MAX_ISO_PACKETS,
};
const DISCOVERY_STORAGE_BYTES: usize = LIMITS.devices
    * (size_of::<usbip::ListedDevice>() + (u8::MAX as usize + 1) * size_of::<usbip::Interface>());
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const IDLE_WAIT: Duration = HEARTBEAT_INTERVAL;
const TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(1);

pub use crate::Mono;

struct Wire {
    connection: crate::Connection,
    pending_completion: Option<(Completion, Instant)>,
}
impl Wire {
    fn new(stream: crate::Stream, budget: Budget) -> Result<Self> {
        Ok(Self {
            connection: crate::Connection::new(stream, budget, LIMITS, TIMEOUT)?,
            pending_completion: None,
        })
    }
    fn completion(&mut self, done: &Completion) -> Result<()> {
        // Encoding retains the native owner and packs ISO ranges directly into
        // the output frame, without a second temporary payload allocation.
        let header = ReturnHeader {
            request: done.reply_context(),
            status: done.status,
            actual_length: done.actual_length,
            start_frame: done.start_frame,
            number_of_packets: done.transfer.header().number_of_packets,
            error_count: done
                .transfer
                .packets()
                .iter()
                .filter(|p| p.status != 0)
                .count() as u32,
        };
        let input = done.transfer.header().direction == Direction::In;
        self.connection
            .send(if input && !done.transfer.layout().is_empty() {
                Frame::ReturnIso {
                    header,
                    data: done.transfer.buffer(),
                    packets: done.transfer.packets(),
                }
            } else {
                Frame::ReturnSubmit {
                    header,
                    data: if input {
                        &done.transfer.buffer()[..done.actual_length as usize]
                    } else {
                        &[]
                    },
                    packets: done.transfer.packets(),
                }
            })
    }
    fn receive_request<E: Access>(
        &mut self,
        engine: &mut E,
        caller: Caller,
        session: SessionId,
        wire_id: u32,
    ) -> Result<bool> {
        if !self.connection.writable() {
            return Ok(false);
        }
        let Some(message) = self.connection.receive(|_, _| Ok(Context::Requests))? else {
            return Ok(false);
        };
        match message.message() {
            Message::Submit(_) => {
                let mut submit = message.into_submit()?;
                let result = submit.prepare_transfer().and_then(|transfer| {
                    engine.with(|engine| {
                        let deadline = if transfer.header().endpoint == 0 {
                            engine.now().saturating_add(TIMEOUT.as_millis() as u64)
                        } else {
                            u64::MAX
                        };
                        engine.submit(caller, session, transfer, deadline)
                    })
                });
                match result {
                    Ok(()) => {}
                    Err(Error::Exhausted) => {
                        engine.with(|engine| {
                            engine.reject_submit(caller, session, submit.header())
                        })?;
                        self.connection
                            .resource_error(submit.header(), submit.layout())?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Message::Unlink {
                seqnum,
                device_id,
                target_seqnum,
            } if *device_id == wire_id => {
                if engine.with(|e| e.unlink(caller, session, *seqnum, *target_seqnum))?
                    == UnlinkState::TooLate
                {
                    self.connection.send(&Message::ReturnUnlink {
                        seqnum: *seqnum,
                        status: 0,
                    })?;
                }
            }
            _ => return Err(Error::Invalid),
        }
        Ok(true)
    }

    fn send_completion<E: Access>(
        &mut self,
        engine: &mut E,
        caller: Caller,
        session: SessionId,
    ) -> Result<bool> {
        if !self.connection.writable() {
            return Ok(false);
        }
        if self.pending_completion.is_none() {
            let Some(event) = engine.with(|e| e.next_transfer_event(caller, session))? else {
                return Ok(false);
            };
            match event {
                TransferEvent::Complete(done) => {
                    self.pending_completion = Some((done, Instant::now()))
                }
                TransferEvent::Unlinked { sequence } => {
                    self.connection.send(&Message::ReturnUnlink {
                        seqnum: sequence,
                        status: usbip::status::CONNECTION_RESET,
                    })?;
                    return Ok(true);
                }
                TransferEvent::Failed { error, .. } => return Err(error),
            }
        }
        let (done, started) = self.pending_completion.take().unwrap();
        if started.elapsed() >= TIMEOUT {
            return Err(Error::Deadline);
        }
        // Register before checking credit so a concurrent release cannot be lost.
        // Keep receiving bounded requests/cancellations while output admission waits.
        let wake = self.connection.waker();
        self.connection.budget.notify_available(wake.clone());
        match self.completion(&done) {
            Ok(()) => self.connection.budget.cancel_notification(&wake),
            Err(Error::Exhausted) => {
                self.pending_completion = Some((done, started));
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        Ok(true)
    }
}
pub(crate) trait Access {
    type Backend: ExporterBackend;
    type Clock: Clock;
    // Shared hosts drive completion/deadline scans on a dedicated scheduler.
    const SHARED: bool = false;
    fn with<T>(
        &mut self,
        f: impl FnOnce(&mut Engine<Self::Backend, Self::Clock>) -> Result<T>,
    ) -> Result<T>;
}
impl<B: ExporterBackend, C: Clock> Access for Engine<B, C> {
    type Backend = B;
    type Clock = C;
    fn with<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        f(self)
    }
}
impl<B: ExporterBackend, C: Clock> Access for &std::sync::Mutex<Engine<B, C>> {
    const SHARED: bool = true;
    type Backend = B;
    type Clock = C;
    fn with<T>(&mut self, f: impl FnOnce(&mut Engine<B, C>) -> Result<T>) -> Result<T> {
        f(&mut *self.lock().map_err(|_| Error::Internal)?)
    }
}
/// Serve an explicitly authorized raw loopback connection. Secure peers use
/// [`crate::host::Host`], which binds identity and control liveness.
pub fn serve_insecure<B: ExporterBackend, C: Clock>(
    engine: &mut Engine<B, C>,
    stream: crate::Stream,
    caller: Caller,
) -> Result<()> {
    if stream.caller().is_some() {
        return Err(Error::Denied);
    }
    let wire = Wire::new(stream, engine.budget())?;
    engine.set_waker(Some(wire.connection.waker()));
    let result = serve_on(engine, wire, caller, None);
    engine.set_waker(None);
    result
}
pub(crate) fn authenticated<E: Access>(
    engine: &mut E,
    stream: crate::Stream,
    alive: &crate::host::Lease,
    budget: Budget,
) -> Result<()> {
    let caller = stream.caller().ok_or(Error::Denied)?;
    let wire = Wire::new(stream, budget)?;
    serve_on(engine, wire, caller, Some(alive))
}
#[derive(Debug)]
enum Phase {
    Discovery,
    Policy,
    Attach,
    Transfer,
}

fn serve_on<E: Access>(
    engine: &mut E,
    mut wire: Wire,
    caller: Caller,
    alive: Option<&crate::host::Lease>,
) -> Result<()> {
    let mut session = None;
    let mut phase = Phase::Discovery;
    let result = run(engine, &mut wire, caller, &mut session, alive, &mut phase);
    if let Err(error) = &result {
        knightbus_core::diagnostics::warn!(
            "event=usb_session_failed phase={phase:?} error={error:?}"
        );
    }
    wire.connection.close();
    if let Some(id) = session {
        engine.with(|e| {
            e.set_session_waker(caller, id, None)?;
            e.disconnect(id)
        })?;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let closed = engine.with(|e| {
                e.tick();
                let Reply::Session(s) = e.execute(caller, Command::Status(id), u64::MAX)? else {
                    return Err(Error::Internal);
                };
                Ok(s.state == SessionState::Closed)
            })?;
            if closed {
                engine.with(|e| e.execute(caller, Command::Forget(id), u64::MAX))?;
                break;
            }
            if Instant::now() >= deadline {
                knightbus_core::diagnostics::warn!("event=detach error=Cleanup");
                return Err(Error::Cleanup);
            }
            std::thread::sleep(POLL);
        }
        knightbus_core::diagnostics::info!("event=detach outcome=closed");
    }
    result
}
fn run<E: Access>(
    engine: &mut E,
    wire: &mut Wire,
    caller: Caller,
    session: &mut Option<SessionId>,
    alive: Option<&crate::host::Lease>,
    phase: &mut Phase,
) -> Result<()> {
    let start = Instant::now();
    if let Some(alive) = alive {
        alive.check()?;
    }
    let request = loop {
        if let Some(alive) = alive {
            alive.check()?;
        }
        if let Some(request) = wire
            .connection
            .receive(|_, _| Ok(Context::ManagementRequests))?
        {
            break request;
        }
        if start.elapsed() >= TIMEOUT {
            return Err(Error::Deadline);
        }
        wire.connection
            .wait(TIMEOUT.saturating_sub(start.elapsed()))?;
    };
    let bus = match request.message() {
        Message::DevListRequest => {
            // Discovery metadata remains bounded by the host's inventory limit.
            let _storage = engine.with(|e| e.budget().reserve_memory(DISCOVERY_STORAGE_BYTES))?;
            wire.connection.send(&Message::DevListReply {
                status: 0,
                devices: engine.with(|e| Ok(e.discover(caller)))?,
            })?;
            while !wire.connection.writable() {
                wire.connection.flush()?;
                if !wire.connection.writable() {
                    wire.connection.wait(TIMEOUT)?;
                }
            }
            knightbus_core::diagnostics::info!("event=discovery outcome=complete");
            return Ok(());
        }
        Message::ImportRequest(bus) => bus.clone(),
        _ => return Err(Error::Invalid),
    };
    drop(request);
    *phase = Phase::Policy;
    let id = match engine.with(|e| e.import(caller, &bus, e.now() + TIMEOUT.as_millis() as u64)) {
        Ok(id) => id,
        Err(error) => return reject_import(wire, error),
    };
    *session = Some(id);
    engine.with(|e| e.set_session_waker(caller, id, Some(wire.connection.waker())))?;
    *phase = Phase::Attach;
    loop {
        if let Some(alive) = alive
            && let Err(error) = alive.check()
        {
            return reject_import(wire, error);
        }
        let Reply::Session(s) = engine.with(|e| {
            e.tick();
            e.execute(caller, Command::Status(id), u64::MAX)
        })?
        else {
            return Err(Error::Internal);
        };
        if let Some(error) = s.error {
            return reject_import(wire, error);
        }
        if s.state == SessionState::Active {
            break;
        }
        if start.elapsed() >= TIMEOUT {
            return reject_import(wire, Error::Deadline);
        }
        std::thread::sleep(POLL);
    }
    let _metadata = engine.with(|e| e.budget().reserve_memory(DISCOVERY_STORAGE_BYTES))?;
    let device = engine
        .with(|e| Ok(e.discover(caller)))?
        .into_iter()
        .find(|d| d.device.bus_id == bus)
        .ok_or(Error::Denied)?
        .device;
    let wire_id = (device.bus_number << 16) | device.device_number;
    wire.connection.send(&Message::ImportReply {
        status: 0,
        device: Some(Box::new(device)),
    })?;
    knightbus_core::diagnostics::info!("event=attach outcome=active");
    *phase = Phase::Transfer;
    forward(engine, wire, caller, id, wire_id, alive)
}

// Standard USB/IP rejection is sent for backend acquisition failures as well as
// policy failures. Otherwise an authorized importer sees only an unexplained EOF.
fn reject_import(wire: &mut Wire, error: Error) -> Result<()> {
    wire.connection.send(&Message::ImportReply {
        status: 1,
        device: None,
    })?;
    while !wire.connection.writable() {
        wire.connection.flush()?;
        if !wire.connection.writable() {
            wire.connection.wait(TIMEOUT)?;
        }
    }
    Err(error)
}

fn forward<E: Access>(
    engine: &mut E,
    wire: &mut Wire,
    caller: Caller,
    id: SessionId,
    wire_id: u32,
    alive: Option<&crate::host::Lease>,
) -> Result<()> {
    let mut heartbeat = Instant::now();
    loop {
        if let Some(alive) = alive {
            alive.check()?;
        }
        wire.connection.flush()?;
        engine.with(|engine| {
            if !E::SHARED {
                engine.tick();
            }
            if heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                engine.execute(caller, Command::Heartbeat(id), u64::MAX)?;
                heartbeat = Instant::now();
            }
            let Reply::Session(s) = engine.execute(caller, Command::Status(id), u64::MAX)? else {
                return Err(Error::Internal);
            };
            if s.state != SessionState::Active {
                return Err(s.error.unwrap_or(Error::Unavailable));
            }
            Ok(())
        })?;
        // Socket I/O, TLS, decoding and encoding run without the engine lock.
        let progress = wire.receive_request(engine, caller, id, wire_id)?;
        let progress = wire.send_completion(engine, caller, id)? || progress;
        if wire.connection.take_progress() || progress {
            std::thread::yield_now();
        } else {
            wire.connection.wait(IDLE_WAIT)?;
        }
    }
}

#[cfg(test)]
mod tests;
