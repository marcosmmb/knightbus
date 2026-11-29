use super::*;
use crate::runtime::Managed;
#[cfg(any(windows, target_os = "linux"))]
use crate::runtime::Runtime;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::Arc;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Condvar, Mutex},
    time::Instant,
};
const MAX_EVENTS: usize = 64;
const MAX_RETAINED_SESSIONS: usize = 64;
const MAX_SUBSCRIPTIONS: usize = 32;
const WORKER_REAP_INTERVAL: Duration = Duration::from_millis(100);
const TRUST_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const FORWARDING_RESOURCES: ResourceLimits = ResourceLimits {
    bytes: 96 * 1024 * 1024,
    requests: 64,
};

struct State {
    stopped: bool,
    cleanup_failed: bool,
    generation: u64,
    inventory: BTreeMap<DeviceKey, usbip::ListedDevice>,
    discovery: Option<(Vec<usbip::ListedDevice>, Vec<DeviceInfo>)>,
    sessions: BTreeMap<SessionId, Session>,
    descriptions: BTreeMap<DeviceKey, Device>,
    next: u64,
    subscription: u64,
    events: BTreeMap<u64, (u64, VecDeque<Event>)>,
    jobs: VecDeque<(SessionId, DeviceKey, u64)>,
}
impl State {
    fn discover(
        &mut self,
        devices: Vec<usbip::ListedDevice>,
        metadata: Vec<DeviceInfo>,
    ) -> Result<bool> {
        // The authenticated management inventory includes exporter generations.
        // Preserve selectors only while both snapshots are unchanged.
        if self
            .discovery
            .as_ref()
            .is_some_and(|old| old.0 == devices && old.1 == metadata)
        {
            return Ok(false);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Exhausted)?;
        let mut inventory = BTreeMap::new();
        for device in &devices {
            let bus =
                std::str::from_utf8(device.device.bus_id.as_bytes()).map_err(|_| Error::Invalid)?;
            let id = u64::from_str_radix(bus.strip_prefix("kb-").ok_or(Error::Unsupported)?, 16)
                .map_err(|_| Error::Invalid)?;
            if inventory
                .insert(
                    DeviceKey {
                        id: DeviceId(id),
                        generation,
                    },
                    device.clone(),
                )
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        self.inventory = inventory;
        self.generation = generation;
        self.discovery = Some((devices, metadata));
        Ok(true)
    }

    fn remove_session(&mut self, id: SessionId) {
        self.sessions.remove(&id);
        // A descriptor may still belong to another retained or active session.
        self.descriptions.retain(|key, _| {
            self.sessions
                .values()
                .any(|session| session.devices.contains(key))
        });
    }
}
struct Host {
    config: Configuration,
    epoch: u64,
    clock: Instant,
    state: Mutex<State>,
    wake: Condvar,
    budget: Budget,
    identity: Identity,
    peers: Mutex<Peers>,
}
impl Host {
    fn now(&self) -> u64 {
        self.clock.elapsed().as_millis() as u64
    }
    fn emit(state: &mut State, kind: EventKind, session: Option<SessionId>) {
        for (sequence, queue) in state.events.values_mut() {
            *sequence = sequence.saturating_add(1);
            if queue.len() >= MAX_EVENTS {
                queue.clear();
                queue.push_back(Event {
                    sequence: *sequence,
                    kind: EventKind::Resync,
                    session: None,
                });
            } else {
                queue.push_back(Event {
                    sequence: *sequence,
                    kind,
                    session,
                });
            }
        }
    }
    fn update(&self, id: SessionId, lifecycle: SessionState, error: Option<Error>) {
        if let Ok(mut state) = self.state.lock() {
            let session = state.sessions.get_mut(&id).unwrap();
            // Cancellation cannot be undone by a late native attachment.
            if (matches!(
                session.state,
                SessionState::Draining | SessionState::Quarantined
            ) && matches!(lifecycle, SessionState::Acquiring | SessionState::Active))
                || (session.state == SessionState::Quarantined
                    && lifecycle == SessionState::Draining)
                || (session.state == SessionState::Closed && lifecycle != SessionState::Closed)
            {
                return;
            }
            let error = if lifecycle == SessionState::Quarantined {
                Some(Error::Cleanup)
            } else {
                session.error.or(error)
            };
            if session.state != lifecycle || session.error != error {
                session.state = lifecycle;
                session.error = error;
                Self::emit(&mut state, EventKind::Session, Some(id));
            }
        }
    }
    fn cancelled(&self, id: SessionId) -> bool {
        self.state.lock().map_or(true, |s| {
            s.stopped || s.sessions[&id].state == SessionState::Draining
        })
    }
    fn refresh_trust(&self) -> Result<()> {
        let mut current = self.peers.lock().map_err(|_| Error::Internal)?;
        let peers = Store::open_enrollment(&self.config.state)?.peers()?;
        let Role::Importer { peer } = self.config.role else {
            return Err(Error::Invalid);
        };
        if !peers.contains(peer) {
            self.drain_peer(peer)?;
        }
        *current = peers;
        Ok(())
    }
    fn drain_peer(&self, peer: PeerId) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        let mut changed = Vec::new();
        for session in state.sessions.values_mut().filter(|s| s.peer == peer) {
            if !matches!(
                session.state,
                SessionState::Closed | SessionState::Quarantined
            ) {
                session.state = SessionState::Draining;
                session.error = Some(Error::Denied);
                changed.push(session.id);
            }
        }
        for id in changed {
            Self::emit(&mut state, EventKind::Session, Some(id));
        }
        self.wake.notify_all();
        Ok(())
    }
    fn connect(&self, operation: &Operation<'_>) -> Result<(knightbus_transport::Stream, Remote)> {
        let peers = self.peers.lock().map_err(|_| Error::Internal)?.clone();
        connect_with_trust(&self.config, &self.identity, &peers, operation)
    }
    #[cfg(any(windows, target_os = "linux"))]
    fn run(&self) -> Result<()> {
        self.run_jobs(|id, key, deadline| self.forward(id, key, deadline))
    }
    fn run_jobs(
        &self,
        forward: impl Fn(SessionId, DeviceKey, u64) -> Result<()> + Sync,
    ) -> Result<()> {
        std::thread::scope(|scope| {
            let mut refreshed = Instant::now();
            let mut workers: Vec<std::thread::ScopedJoinHandle<'_, ()>> = Vec::new();
            loop {
                if refreshed.elapsed() >= TRUST_REFRESH_INTERVAL {
                    if let Err(error) = self.refresh_trust() {
                        knightbus_core::diagnostics::warn!(
                            "trust reload failed; retaining current peers: {error:?}"
                        );
                    }
                    refreshed = Instant::now();
                }
                let mut index = 0;
                while index < workers.len() {
                    if workers[index].is_finished() {
                        workers
                            .swap_remove(index)
                            .join()
                            .map_err(|_| Error::Cleanup)?;
                    } else {
                        index += 1;
                    }
                }
                let mut state = self.state.lock().map_err(|_| Error::Internal)?;
                if state.stopped && state.jobs.is_empty() && workers.is_empty() {
                    return if state.cleanup_failed {
                        Err(Error::Cleanup)
                    } else {
                        Ok(())
                    };
                }
                if workers.len() < MAX_IMPORT_ATTACHMENTS
                    && let Some((id, key, deadline)) = state.jobs.pop_front()
                {
                    drop(state);
                    if self.cancelled(id) {
                        self.update(id, SessionState::Closed, Some(Error::Cancelled));
                        continue;
                    }
                    let forward = &forward;
                    match std::thread::Builder::new()
                        .name("usb-import".into())
                        .spawn_scoped(scope, move || {
                            // A panic cannot establish native retirement either.
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    forward(id, key, deadline)
                                }))
                                .unwrap_or(Err(Error::Cleanup));
                            if result == Err(Error::Cleanup) {
                                if let Ok(mut state) = self.state.lock() {
                                    state.cleanup_failed = true;
                                }
                                self.update(id, SessionState::Quarantined, Some(Error::Cleanup));
                            } else {
                                self.update(id, SessionState::Closed, result.err());
                            }
                            self.wake.notify_all();
                        }) {
                        Ok(worker) => workers.push(worker),
                        Err(_) => self.update(id, SessionState::Closed, Some(Error::Unavailable)),
                    }
                    continue;
                }
                // Completion can notify just before the thread becomes joinable.
                drop(
                    self.wake
                        .wait_timeout(state, WORKER_REAP_INTERVAL)
                        .map_err(|_| Error::Internal)?,
                );
            }
        })
    }
    #[cfg(any(windows, target_os = "linux"))]
    fn forward(&self, id: SessionId, key: DeviceKey, deadline: u64) -> Result<()> {
        let cancelled = || self.cancelled(id);
        let operation = Operation::new(
            self.clock
                .checked_add(Duration::from_millis(deadline))
                .ok_or(Error::Invalid)?,
            &cancelled,
        );
        let (stream, remote) = self.connect(&operation)?;
        let budget = self.budget.clone();
        #[cfg(windows)]
        let mut forwarding = knightbus_transport::importer::connect_backend_until(
            stream,
            key.id.bus_id(),
            id,
            budget,
            Duration::from_millis(deadline.saturating_sub(self.now()).min(ATTACH_TIMEOUT_MS)),
            &operation,
            knightbus_windows_importer::backend::CAPABILITIES,
            |device, descriptors, budget| -> Result<Box<dyn ImporterBackend>> {
                if let Some(broker) = knightbus_broker::client::inherited() {
                    Ok(Box::new(broker.importer(device, &descriptors, budget)?))
                } else {
                    Ok(Box::new(knightbus_windows_importer::backend::new(
                        || Ok(knightbus_windows_importer::native::Controller::owned()),
                        descriptors,
                        budget,
                    )?))
                }
            },
        )?;
        #[cfg(target_os = "linux")]
        let mut forwarding = knightbus_transport::importer::connect_until(
            stream,
            key.id.bus_id(),
            id,
            budget,
            Duration::from_millis(deadline.saturating_sub(self.now()).min(ATTACH_TIMEOUT_MS)),
            &operation,
            knightbus_linux_importer::native::Controller::new,
        )?;
        loop {
            let expired = self.now() >= deadline && forwarding.state() == ImporterState::Attaching;
            let failure = remote.check().err();
            if self.cancelled(id) || expired || failure.is_some() {
                self.update(
                    id,
                    SessionState::Draining,
                    failure.or(if expired {
                        Some(Error::Deadline)
                    } else {
                        Some(Error::Cancelled)
                    }),
                );
                forwarding.disconnect();
            }
            if let std::task::Poll::Ready(result) = forwarding.tick() {
                return result;
            }
            let state = match forwarding.state() {
                ImporterState::Active => SessionState::Active,
                ImporterState::Attaching => SessionState::Acquiring,
                ImporterState::Draining => SessionState::Draining,
                ImporterState::Quarantined => SessionState::Quarantined,
                ImporterState::Idle => SessionState::Closed,
            };
            if let Some(device) = forwarding.device() {
                let mut shared = self.state.lock().map_err(|_| Error::Internal)?;
                shared.descriptions.entry(key).or_insert_with(|| {
                    let mut d = device.clone();
                    d.key = key;
                    d
                });
            }
            self.update(
                id,
                state,
                (state == SessionState::Quarantined).then_some(Error::Cleanup),
            );
            forwarding.wait();
        }
    }
}
impl Managed for Host {
    fn revoke(&self, peer: PeerId) -> Result<()> {
        self.peers.lock().map_err(|_| Error::Internal)?.revoke(peer);
        self.drain_peer(peer)
    }
    fn execute(&self, caller: Caller, command: Command, deadline: u64) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        if self.now() >= deadline {
            return Err(Error::Deadline);
        }
        // Discovery authenticates before the remote exporter reveals its inventory.
        let discovered = if command == Command::List {
            let cancelled = || self.state.lock().map_or(true, |s| s.stopped);
            let operation = Operation::new(
                self.clock
                    .checked_add(Duration::from_millis(deadline))
                    .ok_or(Error::Invalid)?,
                &cancelled,
            );
            let (stream, remote) = self.connect(&operation)?;
            Some((inventory(stream, &operation)?, remote.inventory().to_vec()))
        } else {
            None
        };
        let peers = self.peers.lock().map_err(|_| Error::Internal)?;
        if matches!(command, Command::Attach(_)) {
            let Role::Importer { peer } = self.config.role else {
                return Err(Error::Invalid);
            };
            if !peers.contains(peer) {
                return Err(Error::Denied);
            }
        }
        let mut s = self.state.lock().map_err(|_| Error::Internal)?;
        if self.now() >= deadline {
            return Err(Error::Deadline);
        }
        match command {
            Command::Version => Ok(Reply::Version(VERSION.into())),
            Command::Info => Ok(Reply::Info {
                version: CONTROL_VERSION,
                epoch: self.epoch,
                now: self.now(),
            }),
            Command::List => {
                if s.stopped {
                    return Err(Error::State);
                }
                let (discovered, metadata) = discovered.ok_or(Error::Internal)?;
                if s.discover(discovered, metadata.clone())? {
                    Self::emit(&mut s, EventKind::Inventory, None);
                }
                Ok(Reply::Devices(
                    s.inventory
                        .iter()
                        .map(|(key, entry)| DeviceInfo {
                            name: metadata
                                .iter()
                                .find(|d| {
                                    d.key.id == key.id
                                        && d.vendor == entry.device.vendor_id
                                        && d.product == entry.device.product_id
                                })
                                .and_then(|d| d.name.clone()),
                            key: *key,
                            vendor: entry.device.vendor_id,
                            product: entry.device.product_id,
                            speed: entry.device.speed,
                            class: entry.device.class,
                            shared: true,
                            busy: s.sessions.values().any(|session| {
                                session.state != SessionState::Closed
                                    && session.devices.iter().any(|d| d.id == key.id)
                            }),
                        })
                        .collect(),
                ))
            }
            Command::Inspect(key) => s
                .descriptions
                .get(&key)
                .cloned()
                .map(|d| Reply::Inspection(Box::new(d)))
                .ok_or(Error::Unavailable),
            Command::Attach(keys) => {
                if s.stopped {
                    return Err(Error::State);
                }
                if keys.len() != 1 || !s.inventory.contains_key(&keys[0]) {
                    return Err(Error::NotFound);
                }
                let active: Vec<_> = s
                    .sessions
                    .values()
                    .filter(|v| v.state != SessionState::Closed)
                    .collect();
                if active
                    .iter()
                    .any(|v| v.devices.iter().any(|d| d.id == keys[0].id))
                {
                    return Err(Error::State);
                }
                if active.len() >= MAX_IMPORT_ATTACHMENTS {
                    return Err(Error::Exhausted);
                }
                if s.sessions.len() >= MAX_RETAINED_SESSIONS {
                    let oldest = *s
                        .sessions
                        .iter()
                        .find(|(_, v)| v.state == SessionState::Closed)
                        .ok_or(Error::Exhausted)?
                        .0;
                    s.remove_session(oldest);
                }
                s.next = s.next.checked_add(1).ok_or(Error::Exhausted)?;
                let id = SessionId {
                    epoch: self.epoch,
                    serial: s.next,
                };
                let Role::Importer { peer } = self.config.role else {
                    unreachable!()
                };
                let session = Session {
                    id,
                    peer,
                    devices: keys.clone(),
                    state: SessionState::Acquiring,
                    error: None,
                };
                s.sessions.insert(id, session.clone());
                s.jobs.push_back((id, keys[0], deadline));
                Self::emit(&mut s, EventKind::Session, Some(id));
                self.wake.notify_all();
                Ok(Reply::Session(session))
            }
            Command::Sessions => Ok(Reply::Sessions(s.sessions.keys().copied().collect())),
            Command::Status(id) => s
                .sessions
                .get(&id)
                .cloned()
                .map(Reply::Session)
                .ok_or(Error::NotFound),
            Command::Detach(id) => {
                let session = s.sessions.get_mut(&id).ok_or(Error::NotFound)?;
                if !matches!(
                    session.state,
                    SessionState::Closed | SessionState::Quarantined
                ) {
                    session.state = SessionState::Draining;
                    Self::emit(&mut s, EventKind::Session, Some(id));
                }
                self.wake.notify_all();
                Ok(Reply::Done)
            }
            Command::Forget(id) => {
                if s.sessions.get(&id).ok_or(Error::NotFound)?.state != SessionState::Closed {
                    return Err(Error::State);
                }
                s.remove_session(id);
                Ok(Reply::Done)
            }
            Command::Subscribe => {
                if s.events.len() >= MAX_SUBSCRIPTIONS {
                    return Err(Error::Exhausted);
                }
                s.subscription = s.subscription.checked_add(1).ok_or(Error::Exhausted)?;
                let id = s.subscription;
                s.events.insert(id, (0, VecDeque::new()));
                Ok(Reply::Subscription(id))
            }
            Command::Poll(id) => Ok(Reply::Event(
                s.events.get_mut(&id).ok_or(Error::Denied)?.1.pop_front(),
            )),
            Command::Unsubscribe(id) => {
                s.events.remove(&id).ok_or(Error::Denied)?;
                Ok(Reply::Done)
            }
            Command::Shutdown => {
                s.stopped = true;
                self.wake.notify_all();
                Ok(Reply::Done)
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn shutdown(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.stopped = true;
            self.wake.notify_all();
        }
    }
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn start(config: &Configuration) -> Result<Runtime> {
    let Role::Importer { peer } = config.role else {
        return Err(Error::Invalid);
    };
    let store = Store::open(&config.state)?;
    let identity = store.identity()?;
    let peers = store.peers()?;
    if !peers.contains(peer) {
        return Err(Error::Denied);
    }
    let host = Arc::new(Host {
        config: config.clone(),
        identity,
        peers: Mutex::new(peers),
        epoch: knightbus_transport::security::epoch()?,
        clock: Instant::now(),
        state: Mutex::new(State {
            stopped: false,
            cleanup_failed: false,
            generation: 0,
            inventory: BTreeMap::new(),
            discovery: None,
            sessions: BTreeMap::new(),
            descriptions: BTreeMap::new(),
            next: 0,
            subscription: 0,
            events: BTreeMap::new(),
            jobs: VecDeque::new(),
        }),
        wake: Condvar::new(),
        budget: Budget::new(FORWARDING_RESOURCES),
    });
    let runner = host.clone();
    Runtime::spawn(host, move || runner.run())
}
#[cfg(test)]
mod tests;
