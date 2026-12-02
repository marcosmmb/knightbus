use crate::{
    queue::Queue,
    wire::{self, Event, Request},
};
use knightbus_core::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Poll, Wake, Waker},
    time::Duration,
};
const INPUT_CAPACITY: usize = 16;
const RETIREMENT_RETRY: Duration = Duration::from_millis(10);
const RESOURCES: ResourceLimits = ResourceLimits {
    bytes: 96 * 1024 * 1024,
    requests: wire::MAX_REQUESTS,
};

#[derive(Default)]
struct Signal {
    pending: Mutex<bool>,
    ready: Condvar,
}
impl Signal {
    fn notify(&self) {
        *self.pending.lock().unwrap() = true;
        self.ready.notify_one();
    }
    fn wait(&self, retry: bool) {
        let pending = self.pending.lock().unwrap();
        let mut pending = if retry {
            self.ready
                .wait_timeout_while(pending, RETIREMENT_RETRY, |pending| !*pending)
                .unwrap()
                .0
        } else {
            self.ready.wait_while(pending, |pending| !*pending).unwrap()
        };
        *pending = false;
    }
}
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.notify();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// Latched supervisor cancellation. Cancellation starts native drain; it never
/// acknowledges retirement or frees callbacks' storage.
#[derive(Clone, Default)]
pub struct Stop {
    cancelled: Arc<AtomicBool>,
    wake: Arc<Signal>,
}
impl Stop {
    /// Wake the broker to freeze admission and retire every native owner.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.wake.notify();
    }
}

pub(crate) trait Factory {
    fn inspect(&mut self, registry: u64) -> Result<Device>;
    fn exporter(
        &mut self,
        registry: u64,
        storage: bool,
        generation: u64,
        budget: &Budget,
    ) -> Result<(Device, Box<dyn ExporterBackend + Send>)>;
    fn importer(
        &mut self,
        descriptors: DescriptorSet,
        budget: &Budget,
    ) -> Result<Box<dyn ImporterBackend + Send>>;
}
enum Backend {
    Export {
        backend: Box<dyn ExporterBackend + Send>,
        pending: BTreeSet<TransferId>,
    },
    Import {
        backend: Box<dyn ImporterBackend + Send>,
        pending: BTreeMap<u32, Transfer>,
    },
}
struct Entry {
    device: Device,
    backend: Backend,
    session: Option<SessionId>,
    acquiring: bool,
    active: bool,
    releasing: bool,
    released: bool,
    closing: bool,
}
impl Entry {
    fn bind(&mut self, session: wire::Session) -> Result<SessionId> {
        let session = session.try_into()?;
        if self.session.is_some_and(|owner| owner != session)
            || self.releasing
            || self.released
            || self.closing
        {
            return Err(Error::State);
        }
        self.session = Some(session);
        Ok(session)
    }
    fn owner(&self, session: wire::Session) -> Result<SessionId> {
        let session = session.try_into()?;
        if self.session != Some(session) {
            return Err(Error::State);
        }
        Ok(session)
    }
    fn close(&mut self) {
        self.closing = true;
        self.releasing = !self.released;
        if let Backend::Export { backend, pending } = &mut self.backend {
            for id in pending.iter() {
                backend.cancel(*id);
            }
        }
    }
}
struct Server<F> {
    factory: F,
    budget: Budget,
    next: u64,
    entries: BTreeMap<u64, Entry>,
    output: Arc<Queue<Event>>,
    wake: Arc<Signal>,
    stopping: bool,
    error: Option<Error>,
    endpoint: Option<EndpointIdentity>,
}
/// File identity of the worker socket, never an arbitrary path.
#[derive(Clone, Copy, Debug)]
pub struct EndpointIdentity {
    /// Filesystem device.
    pub device: u64,
    /// Socket inode.
    pub inode: u64,
}
impl<F: Factory> Server<F> {
    fn send(&self, event: Event) -> Result<()> {
        let control = !matches!(event, Event::Completed { .. } | Event::Transfer { .. });
        self.output.push(event, control)
    }
    fn stop(&mut self, error: Option<Error>) {
        self.stopping = true;
        self.error = self.error.or(error);
        for entry in self.entries.values_mut() {
            entry.close();
        }
    }
    fn insert(&mut self, device: Device, mut backend: Backend) -> Result<(u64, Vec<u8>)> {
        if self.entries.len() >= wire::MAX_HANDLES {
            return Err(Error::Exhausted);
        }
        self.next = self.next.checked_add(1).ok_or(Error::Exhausted)?;
        let handle = self.next;
        let waker = Some(Waker::from(self.wake.clone()));
        match &mut backend {
            Backend::Export { backend, .. } => backend.set_waker(waker),
            Backend::Import { backend, .. } => backend.set_waker(waker),
        }
        let bytes = wire::device_bytes(&device)?;
        self.entries.insert(
            handle,
            Entry {
                device,
                backend,
                session: None,
                acquiring: false,
                active: false,
                releasing: false,
                released: false,
                closing: false,
            },
        );
        Ok((handle, bytes))
    }
    fn request(&mut self, request: Request) -> Result<()> {
        if self.stopping && !matches!(request, Request::Bound { .. }) {
            return Ok(());
        }
        match request {
            Request::Shutdown { error } => self.stop(error),
            Request::Bound { device, inode } => {
                if self.endpoint.is_some() || inode == 0 {
                    return Err(Error::Invalid);
                }
                self.endpoint = Some(EndpointIdentity { device, inode });
            }
            Request::Inspect { id, registry } => {
                let result = self
                    .factory
                    .inspect(registry)
                    .and_then(|device| Ok((0, wire::device_bytes(&device)?)));
                self.send(Event::Opened { id, result })?;
            }
            Request::Export {
                id,
                registry,
                storage,
            } => {
                let result = (|| {
                    if self.entries.len() >= wire::MAX_HANDLES {
                        return Err(Error::Exhausted);
                    }
                    let generation = self.next.checked_add(1).ok_or(Error::Exhausted)?;
                    let (device, backend) =
                        self.factory
                            .exporter(registry, storage, generation, &self.budget)?;
                    self.insert(
                        device,
                        Backend::Export {
                            backend,
                            pending: BTreeSet::new(),
                        },
                    )
                })();
                self.send(Event::Opened { id, result })?;
            }
            Request::Import {
                id,
                device,
                descriptor,
                configuration,
                bos,
                speed,
            } => {
                let result = (|| {
                    if self.entries.len() >= wire::MAX_HANDLES {
                        return Err(Error::Exhausted);
                    }
                    let device = wire::device(&device)?;
                    let speed = topology::Speed::try_from(speed).map_err(|_| Error::Invalid)?;
                    let descriptors =
                        DescriptorSet::new(&self.budget, &descriptor, &configuration, &bos, speed)?;
                    // Metadata is an untrusted selector; native topology comes
                    // exclusively from the separately validated descriptors.
                    if device.wire.speed != speed as u32
                        || device.configurations
                            != vec![descriptors::configuration(&configuration)?]
                        || device.wire.vendor_id
                            != topology::u16_at(&descriptor, topology::device::VENDOR)
                        || device.wire.product_id
                            != topology::u16_at(&descriptor, topology::device::PRODUCT)
                    {
                        return Err(Error::Invalid);
                    }
                    let backend = self.factory.importer(descriptors, &self.budget)?;
                    self.insert(
                        device,
                        Backend::Import {
                            backend,
                            pending: BTreeMap::new(),
                        },
                    )
                })();
                self.send(Event::Opened { id, result })?;
            }
            Request::Claim { handle, session } | Request::Attach { handle, session } => {
                let key = self.entries.get(&handle).ok_or(Error::NotFound)?.device.key;
                let busy = self.entries.iter().any(|(&other, entry)| {
                    other != handle
                        && entry.device.key.id == key.id
                        && matches!(entry.backend, Backend::Export { .. })
                        && (entry.acquiring || entry.active || entry.releasing)
                        && !entry.released
                });
                let entry = self.entries.get_mut(&handle).ok_or(Error::NotFound)?;
                entry.bind(session)?;
                if entry.acquiring || entry.active {
                    return Err(Error::State);
                }
                if busy && matches!(entry.backend, Backend::Export { .. }) {
                    self.send(Event::Claimed {
                        handle,
                        result: Err(Error::Exhausted),
                    })?;
                    return Ok(());
                }
                entry.acquiring = true;
            }
            Request::Release { handle, session } | Request::Detach { handle, session } => {
                let entry = self.entries.get_mut(&handle).ok_or(Error::NotFound)?;
                entry.owner(session)?;
                if entry.released || entry.releasing {
                    return Err(Error::State);
                }
                entry.releasing = true;
            }
            Request::Submit {
                handle,
                session,
                frame,
            } => {
                let entry = self.entries.get_mut(&handle).ok_or(Error::NotFound)?;
                let session = entry.owner(session)?;
                if !entry.active || entry.releasing || entry.closing {
                    return Err(Error::State);
                }
                let transfer = wire::transfer(&frame, &self.budget)?;
                let id = TransferId {
                    session,
                    sequence: transfer.header().seqnum,
                };
                if transfer.header().device_id
                    != entry.device.wire.wire_id().map_err(|_| Error::Invalid)?
                {
                    return Err(Error::Invalid);
                }
                let Backend::Export { backend, pending } = &mut entry.backend else {
                    return Err(Error::Invalid);
                };
                if pending.len() >= wire::MAX_REQUESTS || pending.contains(&id) {
                    return Err(Error::Invalid);
                }
                match backend.submit(id, transfer) {
                    Ok(()) => {
                        pending.insert(id);
                    }
                    Err((error, _)) => self.send(Event::Rejected {
                        handle,
                        sequence: id.sequence,
                        error,
                    })?,
                }
            }
            Request::Cancel {
                handle,
                session,
                sequence,
            } => {
                let entry = self.entries.get_mut(&handle).ok_or(Error::NotFound)?;
                let session = entry.owner(session)?;
                let Backend::Export { backend, pending } = &mut entry.backend else {
                    return Err(Error::Invalid);
                };
                let id = TransferId { session, sequence };
                // A completion can cross cancellation in the opposite pipe.
                if pending.contains(&id) {
                    backend.cancel(id);
                }
            }
            Request::Complete {
                handle,
                session,
                sequence,
                frame,
            } => {
                let entry = self.entries.get_mut(&handle).ok_or(Error::NotFound)?;
                let session = entry.owner(session)?;
                if entry.releasing || entry.closing {
                    return Ok(());
                }
                let Backend::Import { backend, pending } = &mut entry.backend else {
                    return Err(Error::Invalid);
                };
                let transfer = pending.remove(&sequence).ok_or(Error::Invalid)?;
                let done = wire::completion(&frame, transfer)?;
                if backend.complete(session, done).is_err() {
                    return Err(Error::Cleanup);
                }
            }
            Request::Close { handle } => self
                .entries
                .get_mut(&handle)
                .ok_or(Error::NotFound)?
                .close(),
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<bool> {
        let mut events = Vec::new();
        let mut closed = Vec::new();
        let mut retry = false;
        for (&handle, entry) in &mut self.entries {
            let Some(session) = entry.session else {
                if entry.closing {
                    closed.push(handle);
                }
                continue;
            };
            match &mut entry.backend {
                Backend::Export { backend, pending } => {
                    if backend.poll_removed().is_some() {
                        events.push(Event::Removed { handle });
                    }
                    if entry.acquiring
                        && !entry.releasing
                        && let Poll::Ready(result) = backend.claim(session, &entry.device)
                    {
                        entry.acquiring = false;
                        entry.active = result.is_ok();
                        events.push(Event::Claimed { handle, result });
                    }
                    while let Some((id, completion)) = backend.poll_completion() {
                        if !pending.remove(&id) {
                            return Err(Error::Internal);
                        }
                        if !entry.closing {
                            events.push(Event::Completed {
                                handle,
                                sequence: id.sequence,
                                frame: wire::completion_bytes(&completion)?,
                            });
                        }
                    }
                    if entry.releasing {
                        for id in pending.iter() {
                            backend.cancel(*id);
                        }
                        if pending.is_empty() {
                            match backend.release(session, entry.device.key) {
                                Poll::Ready(Ok(())) => {
                                    entry.released = true;
                                    entry.active = false;
                                    entry.acquiring = false;
                                    entry.releasing = false;
                                    if !entry.closing {
                                        events.push(Event::Released {
                                            handle,
                                            result: Ok(()),
                                        });
                                    }
                                }
                                Poll::Ready(Err(_)) => retry = true,
                                Poll::Pending => {}
                            }
                        }
                    }
                }
                Backend::Import { backend, pending } => {
                    if entry.acquiring
                        && !entry.releasing
                        && let Poll::Ready(result) = backend.attach(session, &entry.device)
                    {
                        entry.acquiring = false;
                        entry.active = result.is_ok();
                        events.push(Event::Attached { handle, result });
                    }
                    if entry.active && !entry.releasing && !entry.released && !entry.closing {
                        while pending.len() < wire::MAX_REQUESTS {
                            let Some(transfer) = backend.next_transfer(session, &self.budget)
                            else {
                                break;
                            };
                            let transfer = transfer?;
                            let sequence = transfer.header().seqnum;
                            if pending.contains_key(&sequence) {
                                return Err(Error::Internal);
                            }
                            events.push(Event::Transfer {
                                handle,
                                frame: wire::submit_bytes(&transfer)?,
                            });
                            pending.insert(sequence, transfer);
                        }
                        while let Some(sequence) = backend.next_cancellation(session) {
                            events.push(Event::Cancelled { handle, sequence });
                            if events.len() > wire::MAX_REQUESTS * 2 {
                                return Err(Error::Exhausted);
                            }
                        }
                    }
                    if entry.releasing {
                        match backend.detach(session) {
                            Poll::Ready(Ok(())) => {
                                pending.clear();
                                entry.released = true;
                                entry.active = false;
                                entry.acquiring = false;
                                entry.releasing = false;
                                if !entry.closing {
                                    events.push(Event::Detached {
                                        handle,
                                        result: Ok(()),
                                    });
                                }
                            }
                            Poll::Ready(Err(_)) => retry = true,
                            Poll::Pending => {}
                        }
                    }
                }
            }
            if entry.closing && entry.released {
                closed.push(handle);
            }
        }
        for handle in closed {
            self.entries.remove(&handle);
            if !self.stopping {
                events.push(Event::Closed { handle });
            }
        }
        for event in events {
            if !self.stopping {
                self.send(event)?;
            }
        }
        Ok(retry)
    }
}

/// Serve native requests from one already authenticated child. EOF freezes
/// admission and drains actual native owners before this function returns.
pub fn serve(input: impl Read + Send + 'static, output: impl Write + Send + 'static) -> Result<()> {
    serve_until(input, output, Stop::default())
}
/// Serve with an OS-shutdown notification owned by the native supervisor.
pub fn serve_until(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    stop: Stop,
) -> Result<()> {
    serve_with(super::native::Native, input, output, stop)
}
pub(crate) fn serve_with(
    factory: impl Factory,
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    stop: Stop,
) -> Result<()> {
    serve_with_hook(factory, input, output, stop, None)
}
/// The supervisor terminates its exact child after native drain, before joining
/// pipe I/O. This prevents an unread pipe from retaining the elevated owner.
/// Intentional termination after clean drain is a successful service shutdown.
pub fn serve_supervised(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    stop: Stop,
    mut drained: impl FnMut(Option<EndpointIdentity>),
) -> Result<()> {
    serve_with_hook(
        super::native::Native,
        input,
        output,
        stop,
        Some(&mut drained),
    )
}
fn serve_with_hook(
    factory: impl Factory,
    mut input: impl Read + Send + 'static,
    mut output: impl Write + Send + 'static,
    stop: Stop,
    drained: Option<&mut dyn FnMut(Option<EndpointIdentity>)>,
) -> Result<()> {
    let wake = stop.wake.clone();
    let disconnected = Arc::new(AtomicBool::new(false));
    let (send, receive) = mpsc::sync_channel(INPUT_CAPACITY);
    let read_wake = wake.clone();
    let read_disconnected = disconnected.clone();
    std::thread::Builder::new()
        .name("native-request-reader".into())
        .spawn(move || {
            while let Ok(request) = wire::read(&mut input) {
                if send.send(request).is_err() {
                    break;
                }
                read_wake.notify();
            }
            read_disconnected.store(true, Ordering::Release);
            read_wake.notify();
        })
        .map_err(|_| Error::Unavailable)?;
    let output_queue = Arc::new(Queue::default());
    let writer_queue = output_queue.clone();
    let write_disconnected = disconnected.clone();
    let write_wake = wake.clone();
    let writer = std::thread::Builder::new()
        .name("native-event-writer".into())
        .spawn(move || {
            while let Some(event) = writer_queue.pop() {
                if let Err(error) = wire::write(&mut output, &event) {
                    write_disconnected.store(true, Ordering::Release);
                    write_wake.notify();
                    return Err(error);
                }
            }
            Ok(())
        })
        .map_err(|_| Error::Unavailable)?;
    let mut server = Server {
        factory,
        budget: Budget::new(RESOURCES),
        next: 0,
        entries: BTreeMap::new(),
        output: output_queue,
        wake,
        stopping: false,
        error: None,
        endpoint: None,
    };
    loop {
        if stop.cancelled.load(Ordering::Acquire) {
            server.stop(Some(Error::Cancelled));
        }
        if disconnected.load(Ordering::Acquire) {
            server.stop(Some(Error::Unavailable));
        }
        for _ in 0..INPUT_CAPACITY {
            let Ok(request) = receive.try_recv() else {
                break;
            };
            if let Err(error) = server.request(request) {
                server.stop(Some(error));
            }
        }
        let retry = match server.tick() {
            Ok(retry) => retry,
            Err(error) => {
                server.stop(Some(error));
                true
            }
        };
        if server.stopping && server.entries.is_empty() {
            break;
        }
        server.wake.wait(retry);
    }
    let supervised = drained.is_some();
    if let Some(drained) = drained {
        drained(server.endpoint);
    } else if server.error.is_none() {
        server.send(Event::Retired)?;
    }
    server.output.close();
    // Descendants may retain inherited pipe handles. No native owner remains,
    // so pipe I/O must not retain the elevated supervisor's lifetime lock.
    if supervised {
        return server.error.map_or(Ok(()), Err);
    }
    let flushed = writer.join().map_err(|_| Error::Internal)?;
    server.error.map_or(flushed, Err)
}

#[cfg(test)]
#[path = "tests.rs"]
pub(crate) mod tests;
