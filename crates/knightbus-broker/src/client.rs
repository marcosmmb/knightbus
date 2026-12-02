use crate::{
    queue::Queue,
    wire::{self, Event, Request},
};
use knightbus_core::*;
use std::{
    collections::{BTreeMap, VecDeque},
    io::{Read, Write},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    task::{Poll, Waker},
    time::Duration,
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
type OpenResult = Result<(u64, Vec<u8>)>;
static CLIENT: OnceLock<Client> = OnceLock::new();
static OWNER_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Supervisor lifetime, whose exit follows native retirement.
pub fn owner_pid() -> u32 {
    let pid = OWNER_PID.load(Ordering::Acquire);
    if pid == 0 { std::process::id() } else { pid }
}

/// The inherited broker connection, installed before starting service threads.
pub fn inherited() -> Option<&'static Client> {
    CLIENT.get()
}
/// Install private supervisor IPC. Standard output is reserved for this protocol.
pub fn initialize(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    supervisor: u32,
) -> Result<()> {
    CLIENT
        .set(Client::start(input, output, true)?)
        .map_err(|_| Error::State)?;
    OWNER_PID.store(supervisor, Ordering::Release);
    Ok(())
}

#[derive(Default)]
enum Progress {
    #[default]
    Idle,
    Pending,
    Done(Result<()>),
}
struct Incoming {
    frame: Vec<u8>,
    sequence: u32,
    _credit: MemoryReservation,
    count: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for Incoming {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Release);
    }
}
// Vec decoding can geometrically reserve almost twice the frame length. This
// independent staging budget keeps lifecycle reception live under data pressure.
const STAGING_BYTES: usize =
    wire::MAX_REQUESTS * (wire::MAX_TRANSFER_FRAME * 2 + size_of::<Incoming>());
struct State {
    session: Option<SessionId>,
    claim: Progress,
    release: Progress,
    pending: BTreeMap<u32, (TransferId, Transfer, bool)>,
    completed: VecDeque<(TransferId, Completion)>,
    incoming: VecDeque<Incoming>,
    delivered: BTreeMap<u32, bool>,
    cancelled: VecDeque<u32>,
    removed: bool,
    failed: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            session: None,
            claim: Progress::Idle,
            release: Progress::Idle,
            pending: BTreeMap::new(),
            completed: VecDeque::new(),
            incoming: VecDeque::new(),
            delivered: BTreeMap::new(),
            cancelled: VecDeque::new(),
            removed: false,
            failed: false,
        }
    }
}
struct Remote {
    state: Mutex<State>,
    wake: WakeSource,
    budget: Budget,
    budget_waker: Mutex<Option<Waker>>,
}
impl Remote {
    fn cancel_budget_wait(&self) {
        if let Some(waker) = self.budget_waker.lock().unwrap().as_ref() {
            self.budget.cancel_notification(waker);
        }
    }
}
struct Inner {
    next: AtomicU64,
    failed: AtomicBool,
    retired: AtomicBool,
    queue: Queue<Request>,
    opening: Mutex<BTreeMap<u64, mpsc::SyncSender<OpenResult>>>,
    devices: Mutex<BTreeMap<u64, Arc<Remote>>>,
    staging: Budget,
    incoming: Arc<std::sync::atomic::AtomicUsize>,
}
impl Inner {
    fn fail(&self) {
        self.failed.store(true, Ordering::Release);
        self.queue.close();
        self.opening.lock().unwrap().clear();
        for remote in self.devices.lock().unwrap().values() {
            let mut state = remote.state.lock().unwrap();
            state.failed = true;
            state.removed = true;
            drop(state);
            remote.wake.notify();
        }
    }
    fn event(&self, event: Event) -> Result<()> {
        let (handle, event) = match event {
            Event::Opened { id, result } => {
                self.opening
                    .lock()
                    .map_err(|_| Error::Internal)?
                    .remove(&id)
                    .ok_or(Error::Invalid)?
                    .send(result)
                    .map_err(|_| Error::Unavailable)?;
                return Ok(());
            }
            Event::Retired => {
                self.retired.store(true, Ordering::Release);
                return Ok(());
            }
            Event::Closed { handle } => {
                self.devices
                    .lock()
                    .map_err(|_| Error::Internal)?
                    .remove(&handle)
                    .ok_or(Error::Invalid)?;
                return Ok(());
            }
            event => {
                let handle = match &event {
                    Event::Claimed { handle, .. }
                    | Event::Released { handle, .. }
                    | Event::Completed { handle, .. }
                    | Event::Rejected { handle, .. }
                    | Event::Removed { handle }
                    | Event::Attached { handle, .. }
                    | Event::Transfer { handle, .. }
                    | Event::Cancelled { handle, .. }
                    | Event::Detached { handle, .. } => *handle,
                    _ => unreachable!(),
                };
                (handle, event)
            }
        };
        let remote = self
            .devices
            .lock()
            .map_err(|_| Error::Internal)?
            .get(&handle)
            .cloned()
            .ok_or(Error::Invalid)?;
        let mut state = remote.state.lock().map_err(|_| Error::Internal)?;
        match event {
            Event::Claimed { result, .. } | Event::Attached { result, .. } => {
                if !matches!(state.claim, Progress::Pending) {
                    return Err(Error::State);
                }
                state.claim = Progress::Done(result);
            }
            Event::Released { result, .. } | Event::Detached { result, .. } => {
                if !matches!(state.release, Progress::Pending) {
                    return Err(Error::State);
                }
                state.release = Progress::Done(result);
                if result.is_ok() {
                    state.incoming.clear();
                    state.delivered.clear();
                    state.cancelled.clear();
                }
            }
            Event::Completed {
                sequence, frame, ..
            } => {
                let (id, transfer, _) = state.pending.remove(&sequence).ok_or(Error::Invalid)?;
                state
                    .completed
                    .push_back((id, wire::completion(&frame, transfer)?));
            }
            Event::Rejected {
                sequence, error, ..
            } => {
                let (id, transfer, _) = state.pending.remove(&sequence).ok_or(Error::Invalid)?;
                state.completed.push_back((
                    id,
                    Completion {
                        transfer,
                        status: exporter::status(error),
                        actual_length: 0,
                        start_frame: 0,
                    },
                ));
            }
            Event::Removed { .. } => state.removed = true,
            Event::Transfer { frame, .. } => {
                let sequence = wire::sequence(&frame)?;
                if state.incoming.len() + state.delivered.len() >= wire::MAX_REQUESTS
                    || state
                        .incoming
                        .iter()
                        .any(|entry| entry.sequence == sequence)
                    || state.delivered.contains_key(&sequence)
                {
                    return Err(Error::Exhausted);
                }
                let credit = self
                    .staging
                    .reserve_memory(frame.capacity() + size_of::<Incoming>())?;
                #[allow(deprecated)]
                self.incoming
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                        (count < wire::MAX_REQUESTS).then_some(count + 1)
                    })
                    .map_err(|_| Error::Exhausted)?;
                state.incoming.push_back(Incoming {
                    frame,
                    sequence,
                    _credit: credit,
                    count: self.incoming.clone(),
                });
            }
            Event::Cancelled { sequence, .. } => {
                if state.cancelled.len() >= wire::MAX_REQUESTS {
                    return Err(Error::Exhausted);
                }
                let queued = state
                    .incoming
                    .iter()
                    .any(|entry| entry.sequence == sequence);
                let delivered = state.delivered.get(&sequence) == Some(&false);
                if (queued || delivered) && !state.cancelled.contains(&sequence) {
                    state.cancelled.push_back(sequence);
                }
            }
            _ => return Err(Error::Invalid),
        }
        drop(state);
        remote.wake.notify();
        Ok(())
    }
}

/// Handle to the authenticated inherited channel; there is no reconnect or replay.
#[derive(Clone)]
pub struct Client(Arc<Inner>);
impl Client {
    #[cfg(all(test, unix))]
    fn new(input: impl Read + Send + 'static, output: impl Write + Send + 'static) -> Result<Self> {
        Self::start(input, output, false)
    }
    fn start(
        mut input: impl Read + Send + 'static,
        mut output: impl Write + Send + 'static,
        exit_on_disconnect: bool,
    ) -> Result<Self> {
        let inner = Arc::new(Inner {
            next: AtomicU64::new(1),
            failed: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            queue: Queue::default(),
            opening: Mutex::new(BTreeMap::new()),
            devices: Mutex::new(BTreeMap::new()),
            staging: Budget::new(ResourceLimits {
                bytes: STAGING_BYTES,
                requests: 0,
            }),
            incoming: Arc::default(),
        });
        let writer = inner.clone();
        std::thread::Builder::new()
            .name("native-broker-writer".into())
            .spawn(move || {
                while let Some(request) = writer.queue.pop() {
                    if wire::write(&mut output, &request).is_err() {
                        writer.fail();
                        if exit_on_disconnect {
                            std::process::exit(1);
                        }
                        break;
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        let reader = inner.clone();
        std::thread::Builder::new()
            .name("native-broker-reader".into())
            .spawn(move || {
                loop {
                    if wire::read(&mut input)
                        .and_then(|event| reader.event(event))
                        .is_err()
                    {
                        reader.fail();
                        if exit_on_disconnect {
                            std::process::exit(if reader.retired.load(Ordering::Acquire) {
                                0
                            } else {
                                1
                            });
                        }
                        break;
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self(inner))
    }
    fn open(&self, request: impl FnOnce(u64) -> Request) -> OpenResult {
        if self.0.failed.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        #[allow(deprecated)]
        let id = self
            .0
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?;
        let (send, receive) = mpsc::sync_channel(1);
        {
            let mut opening = self.0.opening.lock().map_err(|_| Error::Internal)?;
            if opening.len() >= wire::MAX_DEVICES {
                return Err(Error::Exhausted);
            }
            opening.insert(id, send);
        }
        if let Err(error) = self.0.queue.push(request(id), true) {
            self.0.opening.lock().unwrap().remove(&id);
            return Err(error);
        }
        // A timeout is ambiguous: fail the entire channel, never replay an open.
        match receive.recv_timeout(OPEN_TIMEOUT) {
            Ok(result) => result,
            Err(_) => {
                self.0.fail();
                Err(Error::Unavailable)
            }
        }
    }
    fn remote(&self, handle: u64, budget: Budget) -> Result<Arc<Remote>> {
        let mut devices = self.0.devices.lock().map_err(|_| Error::Internal)?;
        if handle == 0 || devices.len() >= wire::MAX_HANDLES || devices.contains_key(&handle) {
            return Err(Error::Exhausted);
        }
        let remote = Arc::new(Remote {
            state: Mutex::new(State::default()),
            wake: WakeSource::default(),
            budget,
            budget_waker: Mutex::new(None),
        });
        devices.insert(handle, remote.clone());
        Ok(remote)
    }
    /// Inspect a physical registry generation without claiming it.
    pub fn inspect(&self, registry: u64) -> Result<Device> {
        let (_, bytes) = self.open(|id| Request::Inspect { id, registry })?;
        wire::device(&bytes)
    }
    /// Prepare a bounded export from the broker's own physical snapshot.
    pub fn exporter(
        &self,
        registry: u64,
        storage: bool,
        budget: Budget,
    ) -> Result<(Device, Exporter)> {
        let (handle, bytes) = self.open(|id| Request::Export {
            id,
            registry,
            storage,
        })?;
        let device = wire::device(&bytes)?;
        let remote = self.remote(handle, budget)?;
        Ok((
            device.clone(),
            Exporter {
                client: self.clone(),
                handle,
                device,
                remote,
            },
        ))
    }
    /// Prepare a native import from independently validated USB descriptors.
    pub fn importer(
        &self,
        device: &Device,
        descriptors: &DescriptorSet,
        budget: Budget,
    ) -> Result<Importer> {
        let bytes = wire::device_bytes(device)?;
        let (handle, _) = self.open(|id| Request::Import {
            id,
            device: bytes,
            descriptor: descriptors.device().to_vec(),
            configuration: descriptors.configuration().to_vec(),
            bos: descriptors.bos().to_vec(),
            speed: descriptors.speed() as u32,
        })?;
        let remote = self.remote(handle, budget)?;
        Ok(Importer {
            client: self.clone(),
            handle,
            device: device.key,
            remote,
        })
    }
    /// Freeze native admission and request retirement. Completion is explicit.
    pub fn shutdown(&self) -> Result<()> {
        self.shutdown_with_result(None)
    }
    /// Preserve the service outcome while its supervisor drains native owners.
    pub fn shutdown_with_result(&self, error: Option<Error>) -> Result<()> {
        self.0.queue.push(Request::Shutdown { error }, true)
    }
    /// Record the worker-created socket identity for narrowly scoped cleanup.
    pub fn bound(&self, device: u64, inode: u64) -> Result<()> {
        self.0.queue.push(Request::Bound { device, inode }, true)
    }
    /// True only after the broker confirms all native owners retired.
    pub fn retired(&self) -> bool {
        self.0.retired.load(Ordering::Acquire)
    }
    /// Loss of the private channel is never a native-retirement acknowledgement.
    pub fn failed(&self) -> bool {
        self.0.failed.load(Ordering::Acquire)
    }
}

fn progress(
    remote: &Remote,
    session: SessionId,
    release: bool,
    send: impl FnOnce() -> Result<()>,
) -> Poll<Result<()>> {
    let mut state = remote.state.lock().unwrap();
    if state.failed {
        return Poll::Ready(Err(if release {
            Error::Cleanup
        } else {
            Error::Unavailable
        }));
    }
    if state.session.is_some_and(|owner| owner != session) {
        return Poll::Ready(Err(Error::State));
    }
    state.session = Some(session);
    let progress = if release {
        &mut state.release
    } else {
        &mut state.claim
    };
    match progress {
        Progress::Idle => match send() {
            Ok(()) => {
                *progress = Progress::Pending;
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(error)),
        },
        Progress::Pending => Poll::Pending,
        Progress::Done(result) => Poll::Ready(*result),
    }
}

/// Nonblocking physical backend proxy. Its buffers never enter native APIs.
pub struct Exporter {
    client: Client,
    handle: u64,
    device: Device,
    remote: Arc<Remote>,
}
impl ExporterBackend for Exporter {
    fn set_waker(&mut self, waker: Option<Waker>) {
        self.remote.wake.register(waker);
    }
    fn manages_topology(&self) -> bool {
        true
    }
    fn poll_removed(&mut self) -> Option<DeviceKey> {
        let mut state = self.remote.state.lock().unwrap();
        std::mem::take(&mut state.removed).then_some(self.device.key)
    }
    fn claim(&mut self, session: SessionId, device: &Device) -> Poll<Result<()>> {
        if device != &self.device {
            return Poll::Ready(Err(Error::Invalid));
        }
        progress(&self.remote, session, false, || {
            self.client.0.queue.push(
                Request::Claim {
                    handle: self.handle,
                    session: session.into(),
                },
                true,
            )
        })
    }
    fn submit(
        &mut self,
        id: TransferId,
        transfer: Transfer,
    ) -> std::result::Result<(), (Error, Transfer)> {
        let mut state = self.remote.state.lock().unwrap();
        let result = (|| {
            if state.failed
                || state.session != Some(id.session)
                || !matches!(state.claim, Progress::Done(Ok(())))
            {
                return Err(Error::State);
            }
            if state.pending.len() + state.completed.len() >= wire::MAX_REQUESTS {
                return Err(Error::Exhausted);
            }
            if state.pending.contains_key(&id.sequence) || id.sequence != transfer.header().seqnum {
                return Err(Error::Invalid);
            }
            let frame = wire::submit_bytes(&transfer)?;
            self.client.0.queue.push(
                Request::Submit {
                    handle: self.handle,
                    session: id.session.into(),
                    frame,
                },
                false,
            )
        })();
        if let Err(error) = result {
            return Err((error, transfer));
        }
        state.pending.insert(id.sequence, (id, transfer, false));
        Ok(())
    }
    fn cancel(&mut self, id: TransferId) {
        let mut state = self.remote.state.lock().unwrap();
        if let Some((owner, _, cancelled)) = state.pending.get_mut(&id.sequence)
            && *owner == id
            && !*cancelled
        {
            if self
                .client
                .0
                .queue
                .push(
                    Request::Cancel {
                        handle: self.handle,
                        session: id.session.into(),
                        sequence: id.sequence,
                    },
                    true,
                )
                .is_ok()
            {
                *cancelled = true;
            } else {
                state.failed = true;
            }
        }
    }
    fn poll_completion(&mut self) -> Option<(TransferId, Completion)> {
        self.remote.state.lock().unwrap().completed.pop_front()
    }
    fn release(&mut self, session: SessionId, key: DeviceKey) -> Poll<Result<()>> {
        if key != self.device.key {
            return Poll::Ready(Err(Error::Invalid));
        }
        progress(&self.remote, session, true, || {
            self.client.0.queue.push(
                Request::Release {
                    handle: self.handle,
                    session: session.into(),
                },
                true,
            )
        })
    }
}
impl Drop for Exporter {
    fn drop(&mut self) {
        let _ = self.client.0.queue.push(
            Request::Close {
                handle: self.handle,
            },
            true,
        );
        // Keep routing records until the process-wide retirement handshake. A
        // queued native event may still arrive after this particular host drops.
    }
}

/// Nonblocking virtual-device backend proxy.
pub struct Importer {
    client: Client,
    handle: u64,
    device: DeviceKey,
    remote: Arc<Remote>,
}
impl ImporterBackend for Importer {
    fn set_waker(&mut self, waker: Option<Waker>) {
        self.remote.cancel_budget_wait();
        *self.remote.budget_waker.lock().unwrap() = waker.clone();
        self.remote.wake.register(waker);
    }
    fn attach(&mut self, session: SessionId, device: &Device) -> Poll<Result<()>> {
        if device.key != self.device {
            return Poll::Ready(Err(Error::Invalid));
        }
        progress(&self.remote, session, false, || {
            self.client.0.queue.push(
                Request::Attach {
                    handle: self.handle,
                    session: session.into(),
                },
                true,
            )
        })
    }
    fn next_transfer(&mut self, session: SessionId, _budget: &Budget) -> Option<Result<Transfer>> {
        let mut state = self.remote.state.lock().unwrap();
        if state.session != Some(session) {
            return Some(Err(Error::State));
        }
        if state.failed {
            return Some(Err(Error::Unavailable));
        }
        let Some(incoming) = state.incoming.front() else {
            self.remote.cancel_budget_wait();
            return None;
        };
        if let Some(waker) = self.remote.budget_waker.lock().unwrap().clone() {
            self.remote.budget.notify_available(waker);
        }
        let transfer = wire::transfer(&incoming.frame, &self.remote.budget);
        if matches!(transfer, Err(Error::Exhausted)) {
            return None;
        }
        self.remote.cancel_budget_wait();
        let sequence = state.incoming.pop_front().unwrap().sequence;
        if transfer.is_ok() {
            state.delivered.insert(sequence, false);
        }
        let cancelled = state.cancelled.contains(&sequence);
        drop(state);
        if cancelled {
            self.remote.wake.notify();
        }
        Some(transfer)
    }
    fn next_cancellation(&mut self, session: SessionId) -> Option<u32> {
        let mut state = self.remote.state.lock().unwrap();
        if state.session != Some(session) {
            return None;
        }
        let index = state
            .cancelled
            .iter()
            .position(|sequence| state.delivered.get(sequence) == Some(&false))?;
        let sequence = state.cancelled.remove(index)?;
        state.delivered.insert(sequence, true);
        Some(sequence)
    }
    fn complete(
        &mut self,
        session: SessionId,
        completion: Completion,
    ) -> std::result::Result<(), Completion> {
        let result = (|| {
            let mut state = self.remote.state.lock().unwrap();
            let sequence = completion.transfer.header().seqnum;
            if state.session != Some(session) || !state.delivered.contains_key(&sequence) {
                return Err(Error::State);
            }
            let frame = wire::completion_bytes(&completion)?;
            self.client.0.queue.push(
                Request::Complete {
                    handle: self.handle,
                    session: session.into(),
                    sequence,
                    frame,
                },
                false,
            )?;
            state.delivered.remove(&sequence);
            state.cancelled.retain(|pending| *pending != sequence);
            Ok(())
        })();
        result.map_err(|_| completion)
    }
    fn detach(&mut self, session: SessionId) -> Poll<Result<()>> {
        self.remote.cancel_budget_wait();
        progress(&self.remote, session, true, || {
            self.client.0.queue.push(
                Request::Detach {
                    handle: self.handle,
                    session: session.into(),
                },
                true,
            )
        })
    }
}
impl Drop for Importer {
    fn drop(&mut self) {
        self.remote.cancel_budget_wait();
        let _ = self.client.0.queue.push(
            Request::Close {
                handle: self.handle,
            },
            true,
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::tests::{Fake, NativeState, SESSION, budget, transfer};
    use std::{os::unix::net::UnixStream, time::Instant};
    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    #[test]
    fn initialized_worker_exits_when_native_parent_disconnects() {
        const CHILD_ENV: &str = "KNIGHTBUS_TEST_BROKER_EOF";
        if std::env::var_os(CHILD_ENV).is_some() {
            let _client = Client::start(std::io::empty(), std::io::sink(), true).unwrap();
            std::thread::sleep(TEST_TIMEOUT);
            panic!("orphan network worker survived broker EOF");
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "client::tests::initialized_worker_exits_when_native_parent_disconnects",
            ])
            .env(CHILD_ENV, "1")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1));
    }
    struct Counter(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn importer(budget: Budget) -> (UnixStream, Client, Importer, Arc<Counter>) {
        let (parent, child) = UnixStream::pair().unwrap();
        let client = Client::new(child.try_clone().unwrap(), child).unwrap();
        let remote = client.remote(1, budget).unwrap();
        {
            let mut state = remote.state.lock().unwrap();
            state.session = Some(SESSION);
            state.claim = Progress::Done(Ok(()));
        }
        let mut importer = Importer {
            client: client.clone(),
            handle: 1,
            device: crate::server::tests::model().key,
            remote,
        };
        let wake = Arc::new(Counter(std::sync::atomic::AtomicUsize::new(0)));
        importer.set_waker(Some(wake.clone().into()));
        (parent, client, importer, wake)
    }
    fn arrival(client: &Client) {
        let frame = wire::submit_bytes(&transfer(&budget(), 1)).unwrap();
        client
            .0
            .event(Event::Transfer { handle: 1, frame })
            .unwrap();
    }
    #[test]
    fn import_byte_pressure_waits_without_self_waking_or_failing_broker() {
        let budget = Budget::new(ResourceLimits {
            bytes: 4096,
            requests: 4,
        });
        let held = budget.buffer(4096 - size_of::<Transfer>()).unwrap();
        let (_parent, client, mut importer, wake) = importer(budget.clone());
        arrival(&client);
        wake.0.store(0, Ordering::Relaxed);
        assert!(importer.next_transfer(SESSION, &budget).is_none());
        assert_eq!(
            wake.0.load(Ordering::Relaxed),
            0,
            "partial admission must not wake its own waiter"
        );
        assert!(!client.failed());
        assert_eq!(client.0.incoming.load(Ordering::Acquire), 1);
        drop(held);
        assert_eq!(wake.0.load(Ordering::Relaxed), 1);
        let transfer = importer.next_transfer(SESSION, &budget).unwrap().unwrap();
        assert_eq!(transfer.header().seqnum, 1);
        assert_eq!(client.0.staging.usage().bytes, 0);
    }
    #[test]
    fn import_request_pressure_keeps_lifecycle_events_live() {
        let budget = Budget::new(ResourceLimits {
            bytes: 4096,
            requests: 1,
        });
        let held = transfer(&budget, 2);
        let (_parent, client, mut importer, wake) = importer(budget.clone());
        arrival(&client);
        assert!(importer.next_transfer(SESSION, &budget).is_none());
        assert_eq!(importer.detach(SESSION), Poll::Pending);
        client
            .0
            .event(Event::Detached {
                handle: 1,
                result: Ok(()),
            })
            .unwrap();
        assert_eq!(importer.detach(SESSION), Poll::Ready(Ok(())));
        assert_eq!(client.0.staging.usage().bytes, 0);
        wake.0.store(0, Ordering::Relaxed);
        drop(held);
        assert_eq!(
            wake.0.load(Ordering::Relaxed),
            0,
            "detach removes the budget subscription"
        );
        assert!(!client.failed());
    }
    #[test]
    fn cancellation_waits_for_local_delivery_and_late_cancellation_is_ignored() {
        let budget = budget();
        let (_parent, client, mut importer, _) = importer(budget.clone());
        arrival(&client);
        client
            .0
            .event(Event::Cancelled {
                handle: 1,
                sequence: 1,
            })
            .unwrap();
        assert_eq!(importer.next_cancellation(SESSION), None);
        let transfer = importer.next_transfer(SESSION, &budget).unwrap().unwrap();
        assert_eq!(importer.next_cancellation(SESSION), Some(1));
        assert_eq!(importer.next_cancellation(SESSION), None);
        importer
            .complete(
                SESSION,
                Completion {
                    transfer,
                    status: usbip::status::CANCELLED,
                    actual_length: 0,
                    start_frame: 0,
                },
            )
            .unwrap();
        client
            .0
            .event(Event::Cancelled {
                handle: 1,
                sequence: 1,
            })
            .unwrap();
        assert_eq!(importer.next_cancellation(SESSION), None);
    }
    struct ObserveEof {
        stream: UnixStream,
        observed: mpsc::SyncSender<()>,
    }
    impl Read for ObserveEof {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let length = self.stream.read(buffer)?;
            if length == 0 {
                let _ = self.observed.send(());
            }
            Ok(length)
        }
    }
    struct Notify(std::thread::Thread);
    impl std::task::Wake for Notify {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    fn until<T>(mut poll: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            if let Some(value) = poll() {
                return value;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "broker progress timed out");
            std::thread::park_timeout(remaining);
        }
    }
    #[test]
    fn inherited_channel_drives_real_proxy_and_preserves_retirement_and_wakeups() {
        let (parent, child) = UnixStream::pair().unwrap();
        let native = Arc::new(Mutex::new(NativeState::default()));
        let factory = Fake(native.clone());
        let worker = std::thread::spawn(move || {
            let end = parent.try_clone().unwrap();
            let result = crate::server::serve_with(
                factory,
                parent.try_clone().unwrap(),
                parent,
                crate::server::Stop::default(),
            );
            // UnixStream clones share both directions, unlike inherited pipes.
            // End the write side even while the request reader still owns a clone.
            end.shutdown(std::net::Shutdown::Write).unwrap();
            result
        });
        let (observed, eof) = mpsc::sync_channel(1);
        let client = Client::new(
            ObserveEof {
                stream: child.try_clone().unwrap(),
                observed,
            },
            child,
        )
        .unwrap();
        let budget = budget();
        let (device, proxy) = client.exporter(1, false, budget.clone()).unwrap();
        let mut backend = exporter::Group::default();
        backend.insert(&device, Box::new(proxy), &budget).unwrap();
        backend.set_waker(Some(Arc::new(Notify(std::thread::current())).into()));
        until(|| match backend.claim(SESSION, &device) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        })
        .unwrap();
        backend
            .submit(
                TransferId {
                    session: SESSION,
                    sequence: 1,
                },
                transfer(&budget, 1),
            )
            .unwrap();
        // The server publishes its request to the fake native owner before this
        // test produces a terminal callback. Wake races are deliberately latched.
        let deadline = Instant::now() + TEST_TIMEOUT;
        while native.lock().unwrap().pending.is_empty() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(budget.usage().requests, 1);
        native.lock().unwrap().finish();
        let (id, done) = until(|| backend.poll_completion());
        assert_eq!(id.session, SESSION);
        assert_eq!(done.transfer.buffer(), &[42; 8]);
        drop(done);
        assert_eq!(budget.usage().requests, 0);
        until(|| match backend.release(SESSION, device.key) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        })
        .unwrap();
        // Registration prepares the new native generation before Group drops
        // the previous proxy. A released physical identity must be reusable.
        let (replacement, proxy) = client.exporter(1, false, budget.clone()).unwrap();
        assert_eq!(replacement.key.id, device.key.id);
        assert_ne!(replacement.key.generation, device.key.generation);
        backend
            .insert(&replacement, Box::new(proxy), &budget)
            .unwrap();
        let next_session = SessionId {
            epoch: SESSION.epoch,
            serial: SESSION.serial + 1,
        };
        until(|| match backend.claim(next_session, &replacement) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        })
        .unwrap();
        until(|| match backend.release(next_session, replacement.key) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        })
        .unwrap();
        drop(backend);
        client.shutdown().unwrap();
        assert_eq!(worker.join().unwrap(), Ok(()));
        // Joining the sender proves the frame was flushed, not that the client
        // reader processed it. EOF follows the terminal event on this stream.
        eof.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(client.retired());
    }
}
