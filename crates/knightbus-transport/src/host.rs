//! Authenticated sessions, peer liveness and shared exporter hosting.
#![forbid(unsafe_code)]
use crate::{
    Stream,
    control::{Framed, Message, Rate, TICKET_BYTES, TIMEOUT},
    security::{Channel, Identity, Peers},
};
use knightbus_core::*;
use ring::rand::SecureRandom;
use std::{
    collections::BTreeMap,
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Wake, Waker},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
const MAX_CONNECTIONS: usize = 32;
// Bound listener work independently from the number of active forwarding workers.
const ACCEPT_BATCH: usize = 16;
const MANAGEMENT_RESERVE: usize = 2;
// Only ticket-backed waiting connections may occupy workers; one per peer
// preserves room for another enrolled peer while a sender withholds its ticket.
const MAX_WAITING_USB: usize = 8;
const MAX_WAITING_USB_PER_PEER: usize = 1;
const MAX_LINKS_PER_PEER: usize = MAX_PEER_CONTROL_LINKS;
const HEARTBEAT: Duration = Duration::from_secs(3);
const LEASE_TIMEOUT: Duration = Duration::from_secs(15);
const HOUSEKEEPING: Duration = Duration::from_secs(1);
const MAX_AUDIT: usize = 256;
const SECURITY_AUDIT_RESERVE: usize = 64;
const MAX_EVENTS: usize = 64;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const MAX_UNGRANTED_LINKS: usize = 1;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const USB_LISTENER: mio::Token = mio::Token(0);
const CONTROL_LISTENER: mio::Token = mio::Token(1);
const LISTENER_COUNT: usize = 2;
const LISTENER_EVENTS: usize = 4;

pub(crate) struct Lease {
    last: Mutex<Instant>,
    open: AtomicBool,
    wake: Mutex<Option<Arc<mio::Waker>>>,
}
impl Lease {
    fn new() -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            open: AtomicBool::new(true),
            wake: Mutex::new(None),
        }
    }
    pub fn check(&self) -> Result<()> {
        if !self.open.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        if self.last.lock().map_err(|_| Error::Internal)?.elapsed() >= LEASE_TIMEOUT {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    fn renew(&self) -> Result<()> {
        self.check()?;
        *self.last.lock().map_err(|_| Error::Internal)? = Instant::now();
        Ok(())
    }
    fn close(&self) {
        self.open.store(false, Ordering::Release);
        if let Ok(wake) = self.wake.lock()
            && let Some(wake) = &*wake
        {
            let _ = wake.wake();
        }
    }
}
impl Wake for Lease {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Ok(wake) = self.wake.lock()
            && let Some(wake) = &*wake
        {
            let _ = wake.wake();
        }
    }
}
#[derive(Default)]
struct Wakes(Mutex<Option<Arc<mio::Waker>>>);
impl Wakes {
    fn signal(&self) {
        if let Ok(waker) = self.0.lock()
            && let Some(waker) = waker.as_ref()
        {
            let _ = waker.wake();
        }
    }
}
impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.signal();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.signal();
    }
}
struct Link {
    peer: PeerId,
    ticket: Option<[u8; TICKET_BYTES]>,
    issued: Instant,
    lease: Arc<Lease>,
}
struct State {
    peers: Arc<Peers>,
    waiting_usb: BTreeMap<PeerId, usize>,
    links: BTreeMap<u64, Link>,
    next: u64,
}
struct UsbAdmission<'a> {
    state: &'a Mutex<State>,
    peer: PeerId,
}
impl Drop for UsbAdmission<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if let Some(count) = state.waiting_usb.get_mut(&self.peer) {
                *count -= 1;
                if *count == 0 {
                    state.waiting_usb.remove(&self.peer);
                }
            }
        }
    }
}
impl State {
    fn enforce_link_limits(&mut self, mut granted: impl FnMut(PeerId) -> bool) {
        let mut retained = BTreeMap::<PeerId, usize>::new();
        self.links.retain(|_, link| {
            let count = retained.entry(link.peer).or_default();
            let limit = if granted(link.peer) {
                MAX_LINKS_PER_PEER
            } else {
                MAX_UNGRANTED_LINKS
            };
            if *count >= limit || link.lease.check().is_err() {
                link.ticket = None;
                link.lease.close();
                false
            } else {
                *count += 1;
                true
            }
        });
    }
    fn reserve_usb(&mut self, peer: PeerId) -> Result<()> {
        if !self.peers.contains(peer) {
            return Err(Error::Denied);
        }
        let waiting = self.waiting_usb.get(&peer).copied().unwrap_or(0);
        let tickets = self
            .links
            .values()
            .filter(|link| {
                link.peer == peer
                    && link.ticket.is_some()
                    && link.issued.elapsed() < TIMEOUT
                    && link.lease.check().is_ok()
            })
            .count();
        if waiting >= tickets {
            return Err(Error::Denied);
        }
        if waiting >= MAX_WAITING_USB_PER_PEER
            || self.waiting_usb.values().sum::<usize>() >= MAX_WAITING_USB
        {
            return Err(Error::Exhausted);
        }
        self.waiting_usb.insert(peer, waiting + 1);
        Ok(())
    }

    fn open_link(
        &mut self,
        peer: PeerId,
        ticket: [u8; TICKET_BYTES],
        lease: Arc<Lease>,
    ) -> Result<u64> {
        if !self.peers.contains(peer) {
            return Err(Error::Denied);
        }
        if self.links.values().filter(|link| link.peer == peer).count() >= MAX_LINKS_PER_PEER {
            return Err(Error::Exhausted);
        }
        self.next = self.next.checked_add(1).ok_or(Error::Exhausted)?;
        self.links.insert(
            self.next,
            Link {
                peer,
                ticket: Some(ticket),
                issued: Instant::now(),
                lease,
            },
        );
        Ok(self.next)
    }
    fn consume_ticket(&mut self, peer: PeerId, ticket: &[u8]) -> Result<Arc<Lease>> {
        if !self.peers.contains(peer) {
            return Err(Error::Denied);
        }
        let link = self
            .links
            .values_mut()
            .find(|link| {
                link.peer == peer
                    && link
                        .ticket
                        .as_ref()
                        .is_some_and(|t| bool::from(t.as_slice().ct_eq(ticket)))
            })
            .ok_or(Error::Denied)?;
        link.lease.check()?;
        if link.issued.elapsed() >= TIMEOUT {
            return Err(Error::Deadline);
        }
        link.ticket = None;
        Ok(link.lease.clone())
    }
}
/// Metadata-only security audit. Consumers must drain promptly; overflow is explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    /// Explicit peer enrollment.
    Paired,
    /// Trust revoked; active streams are being drained.
    Revoked,
    /// Authentication completed.
    Connected,
    /// Connection ended, including its sanitized error.
    Disconnected,
    /// An administrator changed a device grant.
    Permission,
    /// An authenticated data connection passed its one-use ticket check.
    DataConnected,
    /// New records were dropped while the queue was full; resnapshot state.
    Overflow,
}
/// Bounded audit record. No certificates, credentials, USB descriptors or payloads.
#[derive(Clone, Copy, Debug)]
pub struct Audit {
    /// Action being recorded.
    pub kind: AuditKind,
    /// Authenticated identity, when available.
    pub peer: Option<PeerId>,
    /// Sanitized failure category.
    pub error: Option<Error>,
}
/// One authoritative engine shared by management and USB connections.
/// Native callbacks wake a dedicated engine scheduler, which notifies affected sessions.
pub struct Host<B, C> {
    engine: Mutex<Engine<B, C>>,
    peer_budgets: Mutex<BTreeMap<PeerId, Budget>>,
    identity: Identity,
    state: Mutex<State>,
    wakes: Arc<Wakes>,
    audit: Mutex<std::collections::VecDeque<Audit>>,
    anonymous_failures: AtomicU64,
    audit_overflow: AtomicBool,
    audit_dropped: AtomicU64,
    stop: knightbus_ipc::local::Cancellation,
}
impl<B: ExporterBackend, C: Clock> Host<B, C> {
    /// Install authenticated transport around an existing engine and explicit trust store.
    pub fn new(mut engine: Engine<B, C>, identity: Identity, peers: Peers) -> Self {
        let wakes = Arc::new(Wakes::default());
        engine.set_waker(Some(Waker::from(wakes.clone())));
        Self {
            engine: Mutex::new(engine),
            peer_budgets: Mutex::new(BTreeMap::new()),
            identity,
            state: Mutex::new(State {
                peers: Arc::new(peers),
                waiting_usb: BTreeMap::new(),
                links: BTreeMap::new(),
                next: 0,
            }),
            wakes,
            audit: Mutex::new(std::collections::VecDeque::new()),
            anonymous_failures: AtomicU64::new(0),
            audit_overflow: AtomicBool::new(false),
            audit_dropped: AtomicU64::new(0),
            stop: Default::default(),
        }
    }
    fn record(&self, kind: AuditKind, peer: Option<PeerId>, error: Option<Error>) {
        if let Ok(mut queue) = self.audit.lock() {
            let telemetry = |kind| {
                matches!(
                    kind,
                    AuditKind::Connected | AuditKind::Disconnected | AuditKind::DataConnected
                )
            };
            let full = queue.len() >= MAX_AUDIT;
            if full || (telemetry(kind) && queue.len() >= MAX_AUDIT - SECURITY_AUDIT_RESERVE) {
                self.audit_overflow.store(true, Ordering::Release);
                self.audit_dropped.fetch_add(1, Ordering::Relaxed);
                if !telemetry(kind)
                    && let Some(index) = queue.iter().position(|record| telemetry(record.kind))
                {
                    queue.remove(index);
                } else {
                    return;
                }
            }
            queue.push_back(Audit { kind, peer, error });
        }
    }
    /// Drain one audit record; the host decides whether to persist it.
    pub fn audit(&self) -> Option<Audit> {
        let mut queue = self.audit.lock().ok()?;
        queue.pop_front().or_else(|| {
            self.audit_overflow
                .swap(false, Ordering::AcqRel)
                .then_some(Audit {
                    kind: AuditKind::Overflow,
                    peer: None,
                    error: None,
                })
        })
    }
    /// Total audit records discarded or displaced since host creation.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped.load(Ordering::Relaxed)
    }
    /// Failed anonymous admissions, kept separately from security audit records.
    pub fn anonymous_failures(&self) -> u64 {
        self.anonymous_failures.load(Ordering::Relaxed)
    }
    /// Enroll an explicitly confirmed public certificate. Device access stays denied.
    pub fn pair(&self, certificate: Vec<u8>, confirmed: PeerId) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        Arc::make_mut(&mut state.peers).pair(certificate, confirmed)?;
        drop(state);
        self.record(AuditKind::Paired, Some(confirmed), None);
        Ok(())
    }
    /// Revoke trust and end every live control/data connection for this peer.
    pub fn revoke(&self, peer: PeerId) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        Arc::make_mut(&mut state.peers).revoke(peer);
        for link in state.links.values().filter(|link| link.peer == peer) {
            link.lease.close();
        }
        drop(state);
        self.peer_budgets
            .lock()
            .map_err(|_| Error::Internal)?
            .remove(&peer);
        self.engine
            .lock()
            .map_err(|_| Error::Internal)?
            .revoke_peer(peer);
        self.wakes.signal();
        self.record(AuditKind::Revoked, Some(peer), None);
        Ok(())
    }
    /// Add trusted local inventory without replacing the host or active leases.
    pub fn register_backend(
        &self,
        device: Device,
        name: Option<String>,
        install: impl FnOnce(&mut B) -> Result<()>,
    ) -> Result<()> {
        self.engine
            .lock()
            .map_err(|_| Error::Internal)?
            .register_backend(device, name, install)?;
        self.wakes.signal();
        Ok(())
    }
    /// Execute locally authenticated management. Callers come from OS credentials,
    /// never from a network message. Both hosts retain the same core contract.
    pub fn execute(&self, caller: Caller, command: Command, deadline: u64) -> Result<Reply> {
        let changed = !matches!(
            command,
            Command::Info
                | Command::List
                | Command::Sessions
                | Command::Status(_)
                | Command::Poll(_)
                | Command::Permissions(_)
        );
        let permission = matches!(
            command,
            Command::Authorize { .. }
                | Command::LeaseGrant { .. }
                | Command::ReleaseGrant { .. }
                | Command::Unshare(_)
        );
        let shutdown = matches!(command, Command::Shutdown);
        let result = self
            .engine
            .lock()
            .map_err(|_| Error::Internal)?
            .execute(caller, command, deadline);
        if permission {
            self.record(
                AuditKind::Permission,
                Some(caller.peer),
                result.as_ref().err().copied(),
            );
        }
        if shutdown && result.is_ok() {
            self.stop.cancel();
        }
        if changed {
            self.wakes.signal();
        }
        result
    }
    /// Reload protected enrollment records. Removed peers lose grants and live leases.
    /// Replacing the local identity requires a restart, never a silent key switch.
    pub fn refresh(&self, store: &crate::security::Store) -> Result<()> {
        if crate::security::fingerprint(&store.certificate()?) != self.identity.peer() {
            return Err(Error::Denied);
        }
        let peers = store.peers()?;
        let removed: Vec<_> = self
            .state
            .lock()
            .map_err(|_| Error::Internal)?
            .peers
            .identities()
            .filter(|p| !peers.contains(*p))
            .collect();
        for peer in removed {
            self.revoke(peer)?;
        }
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        for peer in peers.identities().filter(|p| !state.peers.contains(*p)) {
            self.record(AuditKind::Paired, Some(peer), None);
        }
        if *state.peers != peers {
            state.peers = Arc::new(peers);
        }
        Ok(())
    }
    /// Stop admission and drain all native ownership. Idempotent.
    pub fn shutdown(&self) {
        self.stop.cancel();
        if let Ok(state) = self.state.lock() {
            for link in state.links.values() {
                link.lease.close();
            }
        }
        if let Ok(mut engine) = self.engine.lock() {
            engine.shutdown();
        }
        self.wakes.signal();
    }
    fn control(&self, stream: Stream) -> Result<()> {
        let caller = stream.caller().ok_or(Error::Denied)?;
        let mut ticket = [0; TICKET_BYTES];
        ring::rand::SystemRandom::new()
            .fill(&mut ticket)
            .map_err(|_| Error::Internal)?;
        let lease = Arc::new(Lease::new());
        let granted = self
            .engine
            .lock()
            .map_err(|_| Error::Internal)?
            .has_grants(caller.peer);
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        if !granted
            && state
                .links
                .values()
                .filter(|l| l.peer == caller.peer)
                .count()
                >= MAX_UNGRANTED_LINKS
        {
            return Err(Error::Exhausted);
        }
        let id = state.open_link(caller.peer, ticket, lease.clone())?;
        drop(state);
        self.record(AuditKind::Connected, Some(caller.peer), None);
        let result = self.control_loop(stream, caller, &lease, ticket);
        lease.close();
        self.wakes.signal();
        self.state
            .lock()
            .map_err(|_| Error::Internal)?
            .links
            .remove(&id);
        self.record(
            AuditKind::Disconnected,
            Some(caller.peer),
            result.as_ref().err().copied(),
        );
        result
    }
    fn control_loop(
        &self,
        stream: Stream,
        caller: Caller,
        lease: &Arc<Lease>,
        ticket: [u8; TICKET_BYTES],
    ) -> Result<()> {
        let mut wire = Framed::new(stream)?;
        *lease.wake.lock().map_err(|_| Error::Internal)? = Some(wire.waker()?);
        let Reply::Subscription(subscription) =
            self.execute(caller, Command::Subscribe, u64::MAX)?
        else {
            return Err(Error::Internal);
        };
        let result = (|| {
            self.engine
                .lock()
                .map_err(|_| Error::Internal)?
                .set_subscription_waker(caller, subscription, Some(Waker::from(lease.clone())))?;
            self.control_messages(&mut wire, caller, lease, ticket, subscription)
        })();
        let _ = self.execute(caller, Command::Unsubscribe(subscription), u64::MAX);
        result
    }

    fn control_messages(
        &self,
        wire: &mut Framed,
        caller: Caller,
        lease: &Lease,
        ticket: [u8; TICKET_BYTES],
        subscription: u64,
    ) -> Result<()> {
        wire.send(&Message::Hello(ticket).encode()?)?;
        let Reply::Devices(devices) = self.execute(caller, Command::List, u64::MAX)? else {
            return Err(Error::Internal);
        };
        wire.send(&Message::Inventory(devices).encode()?)?;
        let mut rate = Rate::new();
        let mut sequence = 0u64;
        loop {
            lease.check()?;
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if let Some(frame) = wire.receive(HOUSEKEEPING)? {
                rate.admit()?;
                let Message::Ping(next) = Message::decode(&frame)? else {
                    return Err(Error::Invalid);
                };
                if next != sequence.checked_add(1).ok_or(Error::Exhausted)? {
                    return Err(Error::Invalid);
                }
                sequence = next;
                lease.renew()?;
                wire.send(&Message::Pong(next).encode()?)?;
            }
            for _ in 0..MAX_EVENTS {
                let Reply::Event(Some(event)) =
                    self.execute(caller, Command::Poll(subscription), u64::MAX)?
                else {
                    break;
                };
                wire.send(&Message::Event(event).encode()?)?;
            }
        }
    }
    fn admit_usb(&self, peer: PeerId) -> Result<UsbAdmission<'_>> {
        self.state
            .lock()
            .map_err(|_| Error::Internal)?
            .reserve_usb(peer)?;
        Ok(UsbAdmission {
            state: &self.state,
            peer,
        })
    }
    fn usb(&self, stream: Stream, admission: UsbAdmission<'_>) -> Result<()> {
        let caller = stream.caller().ok_or(Error::Denied)?;
        let mut wire = Framed::new(stream)?;
        let ticket = wire.receive(TIMEOUT)?.ok_or(Error::Deadline)?;
        let lease = self
            .state
            .lock()
            .map_err(|_| Error::Internal)?
            .consume_ticket(caller.peer, &ticket)?;
        drop(admission);
        self.record(AuditKind::DataConnected, Some(caller.peer), None);
        let budget = {
            let mut budgets = self.peer_budgets.lock().map_err(|_| Error::Internal)?;
            budgets
                .entry(caller.peer)
                .or_insert_with(|| self.engine.lock().expect("engine lock").peer_budget())
                .clone()
        };
        let result =
            crate::exporter::authenticated(&mut &self.engine, wire.into_stream()?, &lease, budget);
        self.record(
            AuditKind::Disconnected,
            Some(caller.peer),
            result.as_ref().err().copied(),
        );
        result
    }
}
impl<B: ExporterBackend + Send, C: Clock + Send> Host<B, C> {
    /// Serve separate authenticated control and USB ports. Admission bounds worker
    /// count before spawning; slow handshakes expire without reaching native USB.
    /// Call `shutdown` from an authorized control endpoint to stop and drain.
    pub fn run(
        &self,
        usb: TcpListener,
        control: TcpListener,
        management: Option<&knightbus_ipc::local::Listener>,
        store: Option<&crate::security::Store>,
    ) -> Result<()> {
        let mut listeners = Listeners::new(usb, control)?;
        let result = std::thread::scope(|scope| -> Result<()> {
            struct StopOnExit<'a, B: ExporterBackend, C: Clock>(&'a Host<B, C>);
            impl<B: ExporterBackend, C: Clock> Drop for StopOnExit<'_, B, C> {
                fn drop(&mut self) {
                    self.0.shutdown();
                }
            }
            let _stop = StopOnExit(self);
            let scheduler = std::thread::Builder::new()
                .name("usb-engine".into())
                .spawn_scoped(scope, || {
                    let result = self.drive_engine();
                    if result.is_err() {
                        self.shutdown();
                    }
                    result
                })
                .map_err(|_| Error::Unavailable)?;
            if let Some(management) = management {
                std::thread::Builder::new()
                    .name("usb-management".into())
                    .spawn_scoped(scope, || {
                        if self.serve_management(management).is_err() {
                            self.shutdown();
                        }
                    })
                    .map_err(|_| Error::Unavailable)?;
            }
            let mut workers = Vec::new();
            let mut handshakes = crate::admission::Handshakes::default();
            let mut refreshed = None::<Instant>;
            let mut config_retry = None::<Instant>;
            while !self.stop.is_cancelled() {
                workers
                    .retain(|worker: &std::thread::ScopedJoinHandle<'_, ()>| !worker.is_finished());
                if refreshed.is_none_or(|last| last.elapsed() >= HOUSEKEEPING) {
                    if let Some(store) = store
                        && let Err(error) = self.refresh(store)
                    {
                        knightbus_core::diagnostics::warn!(
                            "trust reload failed; retaining current peers: {error:?}"
                        );
                    }
                    // Engine -> state is the policy lock order; revoke releases
                    // state before touching peer budgets or the engine.
                    let engine = self.engine.lock().map_err(|_| Error::Internal)?;
                    self.state
                        .lock()
                        .map_err(|_| Error::Internal)?
                        .enforce_link_limits(|peer| engine.has_grants(peer));
                    refreshed = Some(Instant::now());
                }
                let peers = self
                    .state
                    .lock()
                    .map_err(|_| Error::Internal)?
                    .peers
                    .clone();
                if config_retry.is_none_or(|retry| Instant::now() >= retry) {
                    match handshakes.refresh(&self.identity, &peers) {
                        Ok(()) => config_retry = None,
                        Err(error) => {
                            knightbus_core::diagnostics::warn!(
                                "TLS refresh failed; retaining last valid configuration: {error:?}"
                            );
                            config_retry = Some(Instant::now() + HOUSEKEEPING);
                        }
                    }
                }
                // Post-handshake verification below always uses current peers,
                // so a retained TLS configuration cannot restore revoked trust.
                for (channel, stream) in listeners.accept(MAX_CONNECTIONS)? {
                    if handshakes
                        .insert(channel, stream, listeners.poll.registry())
                        .is_err()
                    {
                        self.anonymous_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let (authenticated, failures) =
                    handshakes.advance(listeners.poll.registry(), &peers);
                self.anonymous_failures
                    .fetch_add(failures, Ordering::Relaxed);
                for (channel, stream) in authenticated {
                    if workers.len() >= MAX_CONNECTIONS - MANAGEMENT_RESERVE {
                        break;
                    }
                    match channel {
                        Channel::Usb => {
                            let Some(caller) = stream.caller() else {
                                continue;
                            };
                            let Ok(admission) = self.admit_usb(caller.peer) else {
                                continue;
                            };
                            workers.push(scope.spawn(move || {
                                let _ = self.usb(stream, admission);
                            }));
                        }
                        Channel::Control => workers.push(scope.spawn(move || {
                            let _ = self.control(stream);
                        })),
                    }
                }
            }
            self.shutdown();
            scheduler.join().map_err(|_| Error::Cleanup)?
        });
        self.drain()?;
        result
    }

    fn drive_engine(&self) -> Result<()> {
        const ENGINE_WAKE: mio::Token = mio::Token(0);
        const ENGINE_EVENTS: usize = 1;
        let mut poll = mio::Poll::new().map_err(|_| Error::Unavailable)?;
        *self.wakes.0.lock().map_err(|_| Error::Internal)? = Some(Arc::new(
            mio::Waker::new(poll.registry(), ENGINE_WAKE).map_err(|_| Error::Unavailable)?,
        ));
        let mut events = mio::Events::with_capacity(ENGINE_EVENTS);
        let mut cleanup = None;
        loop {
            if self.stop.is_cancelled() {
                cleanup.get_or_insert_with(|| Instant::now() + CLEANUP_TIMEOUT);
            }
            let mut engine = self.engine.lock().map_err(|_| Error::Internal)?;
            engine.tick();
            if cleanup.is_some() && engine.shutdown_complete() {
                return Ok(());
            }
            let mut wait = engine
                .next_wakeup()
                .unwrap_or(HOUSEKEEPING)
                .min(HOUSEKEEPING);
            drop(engine);
            if let Some(end) = cleanup {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Error::Cleanup);
                }
                wait = wait.min(remaining);
            }
            if let Err(error) = poll.poll(&mut events, Some(wait)) {
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(Error::Unavailable);
                }
            }
        }
    }

    fn drain(&self) -> Result<()> {
        self.shutdown();
        // The normal scheduler has retired before this fallback runs. Reuse its
        // native wake registration and absolute cleanup bound instead of 1 ms sleeps.
        self.drive_engine()
    }
    fn serve_management(&self, listener: &knightbus_ipc::local::Listener) -> Result<()> {
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            while !self.stop.is_cancelled() {
                workers
                    .retain(|worker: &std::thread::ScopedJoinHandle<'_, ()>| !worker.is_finished());
                let connection = match listener.accept_cancelled(&self.stop) {
                    Ok(Some(connection)) => connection,
                    Ok(None) => break,
                    Err(Error::Denied) => continue,
                    Err(error) => {
                        self.shutdown();
                        return Err(error);
                    }
                };
                // Local clients retain reserved capacity independent of network admission.
                if workers.len() < MANAGEMENT_RESERVE {
                    workers.push(scope.spawn(move || {
                        let _ = connection.serve(&self.stop, |caller, command, deadline| {
                            self.execute(caller, command, deadline)
                        });
                    }));
                }
            }
            Ok(())
        })
    }
}

fn retry_listener_error(error: &std::io::Error) -> Result<()> {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::Interrupted
        | ErrorKind::WouldBlock => Ok(()),
        ErrorKind::InvalidInput | ErrorKind::NotConnected => Err(Error::Unavailable),
        _ => {
            // Includes descriptor exhaustion (EMFILE/ENFILE). Keep live sessions.
            knightbus_core::diagnostics::warn!("listener temporarily unavailable: {error}");
            std::thread::sleep(ACCEPT_BACKOFF);
            Ok(())
        }
    }
}

struct Listeners {
    usb: mio::net::TcpListener,
    control: mio::net::TcpListener,
    poll: mio::Poll,
    events: mio::Events,
    ready: [bool; LISTENER_COUNT],
}
impl Listeners {
    fn new(usb: TcpListener, control: TcpListener) -> Result<Self> {
        usb.set_nonblocking(true).map_err(|_| Error::Unavailable)?;
        control
            .set_nonblocking(true)
            .map_err(|_| Error::Unavailable)?;
        let mut usb = mio::net::TcpListener::from_std(usb);
        let mut control = mio::net::TcpListener::from_std(control);
        let poll = mio::Poll::new().map_err(|_| Error::Unavailable)?;
        poll.registry()
            .register(&mut usb, USB_LISTENER, mio::Interest::READABLE)
            .map_err(|_| Error::Unavailable)?;
        poll.registry()
            .register(&mut control, CONTROL_LISTENER, mio::Interest::READABLE)
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            usb,
            control,
            poll,
            events: mio::Events::with_capacity(LISTENER_EVENTS),
            ready: [false; LISTENER_COUNT],
        })
    }

    fn accept(&mut self, capacity: usize) -> Result<Vec<(Channel, TcpStream)>> {
        let timeout = if self.ready.iter().any(|ready| *ready) {
            Duration::ZERO
        } else {
            HOUSEKEEPING
        };
        if let Err(error) = self.poll.poll(&mut self.events, Some(timeout)) {
            retry_listener_error(&error)?;
            return Ok(Vec::new());
        }
        for event in &self.events {
            match event.token() {
                USB_LISTENER => self.ready[USB_LISTENER.0] = true,
                CONTROL_LISTENER => self.ready[CONTROL_LISTENER.0] = true,
                _ => {} // Pre-authentication socket readiness is drained below.
            }
        }
        let mut accepted = Vec::new();
        for (token, listener, channel) in [
            (USB_LISTENER, &self.usb, Channel::Usb),
            (CONTROL_LISTENER, &self.control, Channel::Control),
        ] {
            if !self.ready[token.0] {
                continue;
            }
            for _ in 0..ACCEPT_BATCH {
                let (stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        self.ready[token.0] = false;
                        break;
                    }
                    Err(error) => {
                        retry_listener_error(&error)?;
                        break;
                    }
                };
                if accepted.len() < capacity {
                    accepted.push((channel, stream.into()));
                }
            }
        }
        Ok(accepted)
    }
}

mod remote;
pub use remote::Remote;

mod cli;
pub use cli::command;

#[cfg(test)]
mod tests;
