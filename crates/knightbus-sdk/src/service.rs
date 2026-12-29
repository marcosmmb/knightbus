//! Idle-capable service host. Owns setup and native runtimes independently of UI
//! connections. Runtime changes never replay grants, device claims or attachments.
use crate::backends::{capture_ready, driver_status, prerequisites};
use crate::{
    Runtime,
    config::{Configuration, Role},
    core::*,
    ipc::local::{Cancellation, Listener},
};
use knightbus_transport::security::{self, Store};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_CONNECTIONS: usize = 16;
const CAPACITY_POLL: Duration = Duration::from_millis(20);
const BROWSE_DURATION: Duration = Duration::from_secs(2);

const HEX_DIGITS_PER_BYTE: usize = 2;
mod mutation;
use mutation::Mutations;

#[derive(Clone)]
struct Selection {
    runtime: Runtime,
    config: Configuration,
    lease: Option<ImportLease>,
    retiring: Arc<AtomicBool>,
    /// Service IDs map only to subscriptions in this runtime, including across clones.
    subscriptions: Arc<Mutex<BTreeMap<u64, u64>>>,
}
/// Application ownership is independent of IPC connection lifetime.
#[derive(Clone)]
struct ImportLease {
    token: u64,
    expires: Arc<AtomicU64>,
}
impl ImportLease {
    fn new(token: &str, ttl_ms: u64, now: u64) -> Result<Self> {
        let token = crate::config::number(token)?;
        if token == 0 || ttl_ms == 0 || ttl_ms > host::MAX_IMPORT_LEASE_MS {
            return Err(Error::Invalid);
        }
        Ok(Self {
            token,
            expires: Arc::new(AtomicU64::new(now.saturating_add(ttl_ms))),
        })
    }
    fn owns(&self, token: &str) -> Result<()> {
        if crate::config::number(token)? != self.token {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn expired(&self, now: u64) -> bool {
        now >= self.expires.load(Ordering::Acquire)
    }
    // Rust 1.88 predates the equivalent try_update spelling.
    #[allow(deprecated)]
    fn expire(&self, now: u64) -> bool {
        self.expires
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |expires| {
                (now >= expires).then_some(0)
            })
            .is_ok()
    }
    // Rust 1.88 predates the equivalent try_update spelling.
    #[allow(deprecated)]
    fn renew(&self, replacement: &Self, now: u64) -> Result<()> {
        let expires = replacement.expires.load(Ordering::Acquire);
        self.expires
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |previous| {
                (now < previous).then_some(expires)
            })
            .map_err(|_| Error::State)?;
        Ok(())
    }
}
#[cfg(feature = "mdns")]
struct Presence {
    announcement: crate::discovery::Announcement,
    local: host::NearbyComputer,
    port: Option<u16>,
}
/// Account-scoped administrator host. No device is selected at startup.
pub struct Service {
    state: PathBuf,
    app_context: bool,
    embedded: bool,
    clock: Instant,
    driver: Option<host::DriverStatus>,
    epoch: u64,
    selected: Mutex<Option<Selection>>,
    selection_changes: Mutations,
    enrollment_revision: AtomicU64,
    subscription: Mutex<u64>,
    stop: Cancellation,
    #[cfg(feature = "mdns")]
    presence: Mutex<Option<Presence>>,
    pairing: Mutex<Option<crate::pairing::Job>>,
}
pub use knightbus_transport::security::IdentityProtection;

impl Service {
    /// Open an existing identity, or initialize a new absent directory once.
    pub fn open(state: &Path) -> Result<Self> {
        let policy = if knightbus_platform::owner_only_identity() {
            IdentityProtection::OwnerOnly
        } else {
            IdentityProtection::user_default()
        };
        Self::open_with_protection(state, policy)
    }
    /// Select an explicit storage policy for an embedded/headless context.
    /// Account-bound startup also finishes migration of an existing plaintext key.
    pub fn open_with_protection(state: &Path, policy: IdentityProtection) -> Result<Self> {
        let empty = !state.exists()
            || knightbus_ipc::private::Directory::open(state)?
                .names(0)
                .is_ok();
        if empty {
            Store::initialize_with_protection(state, policy)?;
        }
        let store = Store::open(state)?;
        if policy == IdentityProtection::AccountBound {
            store.protect_identity()?;
        }
        Ok(Self {
            state: state.into(),
            app_context: false,
            embedded: false,
            clock: Instant::now(),
            driver: driver_status(),
            epoch: security::epoch()?,
            selected: Mutex::new(None),
            selection_changes: Mutations::default(),
            enrollment_revision: AtomicU64::new(0),
            subscription: Mutex::new(0),
            stop: Cancellation::default(),
            #[cfg(feature = "mdns")]
            presence: Mutex::new(None),
            pairing: Mutex::new(None),
        })
    }
    /// Open the desktop worker after the app authorizes supervisor startup.
    pub fn open_desktop(state: &Path) -> Result<Self> {
        if !capture_ready() {
            return Err(Error::Denied);
        }
        let mut service = Self::open(state)?;
        service.app_context = true;
        Ok(service)
    }
    /// Cancel admission. Native retirement is performed by the serving owner.
    pub fn shutdown(&self) {
        self.stop.cancel();
        if let Ok(mut pairing) = self.pairing.lock() {
            pairing.take();
        }
    }
    /// Execute the shared control contract with trusted local authority.
    pub fn execute(&self, caller: Caller, command: Command, deadline: u64) -> Result<Reply> {
        let result = self.execute_inner(caller, command, deadline);
        // Setup may have committed while a synchronous backend call was running.
        // Keep that state, but never report late success or replay the mutation.
        if self.clock.elapsed().as_millis() as u64 >= deadline {
            return Err(Error::Deadline);
        }
        result
    }
    fn execute_inner(&self, caller: Caller, command: Command, deadline: u64) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        let now = self.clock.elapsed().as_millis() as u64;
        if now >= deadline {
            return Err(Error::Deadline);
        }
        if self.stop.is_cancelled() {
            return Err(Error::State);
        }
        if matches!(command, Command::Version) {
            return Ok(Reply::Version(VERSION.into()));
        }
        if matches!(command, Command::Info) {
            return Ok(Reply::Info {
                version: CONTROL_VERSION,
                epoch: self.epoch,
                now,
            });
        }
        if matches!(command, Command::Shutdown) {
            self.shutdown();
            return Ok(Reply::Done);
        }
        if let Command::Host(request) = command {
            // Serialize replacements, but keep status and management responsive
            // while a runtime starts or waits for native retirement.
            let changes_selection = matches!(
                request,
                host::Request::Export { .. }
                    | host::Request::Import { .. }
                    | host::Request::LeaseImport { .. }
                    | host::Request::RenewImport { .. }
                    | host::Request::ReleaseImport { .. }
                    | host::Request::Clear
                    | host::Request::Revoke { .. }
                    | host::Request::Pair { .. }
            );
            let _change = changes_selection
                .then(|| self.selection_changes.enter())
                .transpose()?;
            if self.clock.elapsed().as_millis() as u64 >= deadline {
                return Err(Error::Deadline);
            }
            let mut selected = self.selected.lock().map_err(|_| Error::Internal)?.clone();
            let result = self.setup(request, &mut selected, deadline);
            if changes_selection && result.is_ok() {
                *self.selected.lock().map_err(|_| Error::Internal)? = selected;
            }
            return result;
        }
        // Read certificates before reserving mutation admission. A concurrent
        // in-process enrollment change invalidates this observation below.
        let revision = self.enrollment_revision.load(Ordering::Acquire);
        if let Command::Authorize {
            peer, allow: true, ..
        }
        | Command::LeaseGrant { peer, .. }
        | Command::RenewGrant { peer, .. } = &command
            && !Store::open_enrollment(&self.state)?
                .peers()?
                .contains(*peer)
        {
            return Err(Error::Denied);
        }
        // Admission and permission changes must finish before a selection can
        // be cleared or a peer revoked. Keep read-only queries independent.
        let _change = matches!(
            command,
            Command::Authorize { .. }
                | Command::LeaseGrant { .. }
                | Command::RenewGrant { .. }
                | Command::ReleaseGrant { .. }
                | Command::Unshare(_)
                | Command::Attach(_)
        )
        .then(|| self.selection_changes.enter())
        .transpose()?;
        if self.clock.elapsed().as_millis() as u64 >= deadline {
            return Err(Error::Deadline);
        }
        if _change.is_some() && revision != self.enrollment_revision.load(Ordering::Acquire) {
            return Err(Error::Exhausted);
        }
        let selected = self.selected.lock().map_err(|_| Error::Internal)?.clone();
        let Some(selection) = selected.as_ref() else {
            return match command {
                Command::List => Ok(Reply::Devices(vec![])),
                Command::Sessions => Ok(Reply::Sessions(vec![])),
                _ => Err(Error::State),
            };
        };
        if selection.retiring.load(Ordering::Acquire)
            && matches!(
                command,
                Command::Attach(_)
                    | Command::Authorize { allow: true, .. }
                    | Command::LeaseGrant { .. }
                    | Command::RenewGrant { .. }
            )
        {
            return Err(Error::State);
        }
        let now = self.clock.elapsed().as_millis() as u64;
        if selection
            .lease
            .as_ref()
            .is_some_and(|lease| lease.expire(now))
        {
            selection.retiring.store(true, Ordering::Release);
            selection.runtime.shutdown();
            if matches!(command, Command::Attach(_)) {
                return Err(Error::State);
            }
        }
        let mut endpoint = selection.runtime.endpoint();
        let remaining = deadline.saturating_sub(self.clock.elapsed().as_millis() as u64);
        let native_deadline = endpoint.now().saturating_add(remaining);
        match command {
            Command::Subscribe => {
                // Never reuse an ID, even after the originating runtime is retired.
                let id = {
                    let mut last = self.subscription.lock().map_err(|_| Error::Internal)?;
                    *last = last.checked_add(1).ok_or(Error::Exhausted)?;
                    *last
                };
                let mut subscriptions = selection
                    .subscriptions
                    .lock()
                    .map_err(|_| Error::Internal)?;
                let Reply::Subscription(native) =
                    endpoint.execute(caller, Command::Subscribe, native_deadline)?
                else {
                    return Err(Error::Internal);
                };
                subscriptions.insert(id, native);
                Ok(Reply::Subscription(id))
            }
            Command::Poll(id) | Command::Unsubscribe(id) => {
                let mut subscriptions = selection
                    .subscriptions
                    .lock()
                    .map_err(|_| Error::Internal)?;
                let native = *subscriptions.get(&id).ok_or(Error::Denied)?;
                let release = matches!(command, Command::Unsubscribe(_));
                let command = if release {
                    Command::Unsubscribe(native)
                } else {
                    Command::Poll(native)
                };
                let reply = endpoint.execute(caller, command, native_deadline)?;
                if release {
                    subscriptions.remove(&id);
                }
                Ok(reply)
            }
            _ => endpoint.execute(caller, command, native_deadline),
        }
    }
    fn setup(
        &self,
        request: host::Request,
        selected: &mut Option<Selection>,
        deadline: u64,
    ) -> Result<Reply> {
        let store = Store::open_enrollment(&self.state)?;
        match request {
            host::Request::Status => {
                self.refresh_presence()?;
                let certificate = store.certificate()?;
                let (role, selection) =
                    selected
                        .as_ref()
                        .map_or((host::Role::Idle, String::new()), |s| {
                            let (role, device) = match &s.config.role {
                                Role::Exporter { registry, .. } => {
                                    (host::Role::Exporter, format!("USB device {registry}"))
                                }
                                Role::Importer { peer } => (
                                    host::Role::Importer,
                                    format!("Computer {}", security::display_fingerprint(*peer)),
                                ),
                            };
                            (
                                role,
                                format!(
                                    "{device}; USB {}; control {}; host {}",
                                    s.config.usb,
                                    s.config.control,
                                    if s.runtime.stopped() {
                                        "stopped"
                                    } else {
                                        "running"
                                    }
                                ),
                            )
                        });
                Ok(Reply::Host(host::Reply::Status(host::Status {
                    fingerprint: security::display_fingerprint(security::fingerprint(&certificate)),
                    certificate: hex(&certificate),
                    peers: store
                        .peers()?
                        .identities()
                        .map(security::display_fingerprint)
                        .collect(),
                    exporter: knightbus_platform::exporter().is_some(),
                    importer: knightbus_platform::importer().is_some(),
                    discovery: cfg!(feature = "mdns"),
                    pin_pairing: true,
                    grant_leases: true,
                    process_id: knightbus_broker::client::owner_pid(),
                    // Direct providers enforce OS access when a device is claimed.
                    capture_ready: capture_ready()
                        || (knightbus_platform::exporter().is_some()
                            && (self.embedded || knightbus_platform::broker_exporter().is_none())),
                    storage_consent_ready: capture_ready() && self.app_context,
                    driver: self.driver,
                    role,
                    selection,
                    guidance: prerequisites(self.driver),
                })))
            }

            host::Request::Physical => {
                let devices = crate::physical::shareable()?;
                if devices.len() > host::MAX_PHYSICAL_DEVICES {
                    return Err(Error::Exhausted);
                }
                Ok(Reply::Host(host::Reply::Physical(
                    devices
                        .into_iter()
                        .map(|d| host::Physical {
                            id: d.id.0.to_string(),
                            registry: d.registry.to_string(),
                            vendor: d.vendor,
                            product: d.product,
                            name: d.name,
                        })
                        .collect(),
                )))
            }
            host::Request::Inspect { registry } => Ok(Reply::Inspection(Box::new(
                crate::physical::inspect(crate::config::number(&registry)?)?,
            ))),
            host::Request::Pair {
                certificate,
                fingerprint,
            } => {
                store.pair(
                    unhex(&certificate)?,
                    security::parse_fingerprint(&fingerprint)?,
                )?;
                self.enrollment_revision.fetch_add(1, Ordering::Release);
                Ok(Reply::Done)
            }
            host::Request::Revoke { fingerprint } => {
                let peer = security::parse_fingerprint(&fingerprint)?;
                self.pairing.lock().map_err(|_| Error::Internal)?.take();
                store.revoke(peer)?;
                self.enrollment_revision.fetch_add(1, Ordering::Release);
                // Push revocation to all live sessions without waiting for disk polling.
                if let Some(selection) = selected.as_ref() {
                    selection.runtime.revoke(peer)?;
                }
                Ok(Reply::Done)
            }
            host::Request::Export {
                registry,
                usb,
                control,
                capture,
                storage_unmounted,
                announce,
            } => {
                let config = Configuration {
                    state: self.state.clone(),
                    usb: address(&usb)?,
                    control: address(&control)?,
                    mdns_name: if announce {
                        Some(format!("knightbus-{:x}", self.epoch))
                    } else {
                        None
                    },
                    role: Role::Exporter {
                        registry: crate::config::number(&registry)?,
                        capture,
                        storage_unmounted,
                        grants: vec![],
                    },
                };
                if let Some(selection) = selected.as_ref() {
                    if selection.retiring.load(Ordering::Acquire) {
                        return Err(Error::State);
                    }
                    // Keep the listener pair, permissions and active native workers.
                    if !matches!(selection.config.role, Role::Exporter { .. })
                        || selection.config.usb != config.usb
                        || selection.config.control != config.control
                    {
                        return Err(Error::State);
                    }
                    selection.runtime.add_exporter(&config)?;
                    Ok(Reply::Done)
                } else {
                    self.select(selected, config)
                }
            }
            host::Request::CheckExport { usb, control } => {
                let selection = selected.as_ref().ok_or(Error::State)?;
                if !matches!(selection.config.role, Role::Exporter { .. })
                    || selection.config.usb != address(&usb)?
                    || selection.config.control != address(&control)?
                {
                    return Err(Error::State);
                }
                Ok(Reply::Done)
            }
            host::Request::CheckImport {
                fingerprint,
                usb,
                control,
            } => {
                let peer = security::parse_fingerprint(&fingerprint)?;
                if !store.peers()?.contains(peer) {
                    return Err(Error::Denied);
                }
                let config = Configuration {
                    state: self.state.clone(),
                    usb: address(&usb)?,
                    control: address(&control)?,
                    mdns_name: None,
                    role: Role::Importer { peer },
                };
                let cancelled = || self.stop.is_cancelled();
                let operation = knightbus_transport::operation::Operation::new(
                    self.clock
                        .checked_add(Duration::from_millis(deadline))
                        .ok_or(Error::Invalid)?,
                    &cancelled,
                );
                // No selected runtime or inventory response can substitute for this
                // exact candidate's two TLS identities and ticket-backed USB link.
                let _authenticated = crate::importer::connect(&config, &operation)?;
                Ok(Reply::Done)
            }
            host::Request::Import {
                fingerprint,
                usb,
                control,
            } => {
                let peer = security::parse_fingerprint(&fingerprint)?;
                if !store.peers()?.contains(peer) {
                    return Err(Error::Denied);
                }
                let config = Configuration {
                    state: self.state.clone(),
                    usb: address(&usb)?,
                    control: address(&control)?,
                    mdns_name: None,
                    role: Role::Importer { peer },
                };
                self.select(selected, config)
            }
            host::Request::LeaseImport {
                fingerprint,
                usb,
                control,
                token,
                ttl_ms,
            } => {
                let lease =
                    ImportLease::new(&token, ttl_ms, self.clock.elapsed().as_millis() as u64)?;
                self.setup(
                    host::Request::Import {
                        fingerprint,
                        usb,
                        control,
                    },
                    selected,
                    deadline,
                )?;
                selected.as_mut().ok_or(Error::Internal)?.lease = Some(lease);
                Ok(Reply::Done)
            }
            host::Request::RenewImport { token, ttl_ms } => {
                let now = self.clock.elapsed().as_millis() as u64;
                let replacement = ImportLease::new(&token, ttl_ms, now)?;
                let selection = selected.as_mut().ok_or(Error::NotFound)?;
                let lease = selection.lease.as_mut().ok_or(Error::Denied)?;
                lease.owns(&token)?;
                if selection.runtime.stopped() {
                    return Err(Error::State);
                }
                lease.renew(&replacement, now)?;
                Ok(Reply::Done)
            }
            host::Request::ReleaseImport { token } => {
                if let Some(selection) = selected.as_mut() {
                    let lease = selection.lease.as_mut().ok_or(Error::Denied)?;
                    lease.owns(&token)?;
                    lease.expires.store(0, Ordering::Release);
                    selection.retiring.store(true, Ordering::Release);
                    selection.runtime.shutdown();
                }
                Ok(Reply::Done)
            }
            host::Request::Clear => {
                let now = self.clock.elapsed().as_millis() as u64;
                if selected
                    .as_ref()
                    .and_then(|s| s.lease.as_ref())
                    .is_some_and(|lease| !lease.expired(now))
                {
                    return Err(Error::State);
                }
                Self::clear(selected)?;
                Ok(Reply::Done)
            }
            host::Request::PairingStart { name, usb, control } => {
                let local = crate::pairing::contact(&store, name, usb, control)?;
                let mut pairing = self.pairing.lock().map_err(|_| Error::Internal)?;
                pairing.take();
                let (job, offer) = crate::pairing::Job::start(self.state.clone(), local)?;
                *pairing = Some(job);
                drop(pairing);
                self.refresh_presence()?;
                Ok(Reply::Host(host::Reply::PairingOffer(offer)))
            }
            host::Request::PairingJoin {
                address: remote,
                pin,
                name,
                usb,
                control,
            } => {
                let local = crate::pairing::contact(&store, name, usb, control)?;
                let remote = address(&remote)?;
                knightbus_transport::pairing::validate_pin(&pin.0)?;
                let mut pairing = self.pairing.lock().map_err(|_| Error::Internal)?;
                pairing.take();
                *pairing = Some(crate::pairing::Job::join(
                    self.state.clone(),
                    local,
                    remote,
                    pin,
                )?);
                drop(pairing);
                self.refresh_presence()?;
                Ok(Reply::Done)
            }
            host::Request::PairingStatus => {
                let progress = self
                    .pairing
                    .lock()
                    .map_err(|_| Error::Internal)?
                    .as_ref()
                    .map_or(
                        Ok(host::PairingProgress::Idle),
                        crate::pairing::Job::progress,
                    )?;
                self.refresh_presence()?;
                Ok(Reply::Host(host::Reply::PairingProgress(progress)))
            }
            host::Request::PairingCancel => {
                self.pairing.lock().map_err(|_| Error::Internal)?.take();
                self.refresh_presence()?;
                Ok(Reply::Done)
            }
            host::Request::Advertise {
                enabled,
                name,
                usb,
                control,
            } => {
                #[cfg(feature = "mdns")]
                {
                    let port = self.pairing_port()?;
                    let mut presence = self.presence.lock().map_err(|_| Error::Internal)?;
                    if !enabled {
                        *presence = None;
                    } else {
                        let local = crate::pairing::contact(&store, name, usb, control)?;
                        let usb = address(&local.usb)?;
                        let control = address(&local.control)?;
                        if let Some(p) = presence.as_mut() {
                            p.announcement.update_computer(
                                &local.name,
                                &local.fingerprint,
                                usb,
                                control,
                                port,
                            )?;
                            p.local = local;
                            p.port = port;
                        } else {
                            let announcement = crate::discovery::Announcement::computer(
                                &local.name,
                                &local.fingerprint,
                                usb,
                                control,
                                port,
                            )?;
                            *presence = Some(Presence {
                                announcement,
                                local,
                                port,
                            });
                        }
                    }
                    Ok(Reply::Done)
                }
                #[cfg(not(feature = "mdns"))]
                {
                    let _ = (enabled, name, usb, control);
                    Err(Error::Unsupported)
                }
            }
            host::Request::Discover => {
                #[cfg(feature = "mdns")]
                {
                    let own =
                        security::display_fingerprint(security::fingerprint(&store.certificate()?));
                    let computers = crate::discovery::computers(BROWSE_DURATION)?
                        .into_iter()
                        .filter(|c| c.fingerprint != own)
                        .collect();
                    Ok(Reply::Host(host::Reply::Nearby(computers)))
                }
                #[cfg(not(feature = "mdns"))]
                {
                    Err(Error::Unsupported)
                }
            }
            host::Request::Browse => {
                #[cfg(feature = "mdns")]
                {
                    Ok(Reply::Host(host::Reply::Hints(
                        crate::discovery::browse(BROWSE_DURATION)?
                            .into_iter()
                            .map(|h| (h.usb.to_string(), h.control.to_string()))
                            .collect(),
                    )))
                }
                #[cfg(not(feature = "mdns"))]
                {
                    let _ = BROWSE_DURATION;
                    Err(Error::Unsupported)
                }
            }
        }
    }
    #[cfg(feature = "mdns")]
    fn pairing_port(&self) -> Result<Option<u16>> {
        Ok(self
            .pairing
            .lock()
            .map_err(|_| Error::Internal)?
            .as_ref()
            .and_then(crate::pairing::Job::port))
    }
    fn refresh_presence(&self) -> Result<()> {
        #[cfg(feature = "mdns")]
        {
            let port = self.pairing_port()?;
            if let Some(p) = self.presence.lock().map_err(|_| Error::Internal)?.as_mut()
                && p.port != port
            {
                p.announcement.update_computer(
                    &p.local.name,
                    &p.local.fingerprint,
                    address(&p.local.usb)?,
                    address(&p.local.control)?,
                    port,
                )?;
                p.port = port;
            }
        }
        Ok(())
    }
    fn select(&self, selected: &mut Option<Selection>, config: Configuration) -> Result<Reply> {
        // Require explicit Clear so a failed new selection cannot destroy a working one.
        if selected.is_some() {
            return Err(Error::State);
        }
        *selected = Some(Selection {
            runtime: Runtime::start(&config)?,
            config,
            lease: None,
            retiring: Arc::new(AtomicBool::new(false)),
            subscriptions: Default::default(),
        });
        Ok(Reply::Done)
    }
    fn clear(selected: &mut Option<Selection>) -> Result<()> {
        if let Some(s) = selected.as_ref() {
            let mut endpoint = s.runtime.endpoint();
            // Selection mutation admission excludes concurrent local grants.
            // Remote callers cannot create grants; without one they cannot attach.
            // Check every prepared device so cleanup never revokes another owner's
            // idle grant merely because that owner has not attached yet.
            if matches!(s.config.role, Role::Exporter { .. }) {
                let Reply::Devices(devices) =
                    endpoint.execute(crate::runtime::ADMIN, Command::List, u64::MAX)?
                else {
                    return Err(Error::Internal);
                };
                if devices.iter().any(|device| device.shared || device.busy) {
                    return Err(Error::State);
                }
            }
            if let Reply::Sessions(ids) =
                endpoint.execute(crate::runtime::ADMIN, Command::Sessions, u64::MAX)?
            {
                for id in ids {
                    if !matches!(
                        endpoint.execute(crate::runtime::ADMIN, Command::Status(id), u64::MAX)?,
                        Reply::Session(Session {
                            state: SessionState::Closed,
                            ..
                        })
                    ) {
                        return Err(Error::State);
                    }
                }
            } else {
                return Err(Error::Internal);
            }
            s.retiring.store(true, Ordering::Release);
            s.runtime.shutdown();
            // Retain the stopped selection while native cleanup progresses. A
            // caller may retry Clear; no request waits inside a native join.
            if !s.runtime.finished()? {
                return Err(Error::Exhausted);
            }
            s.runtime.join()?;
        }
        *selected = None;
        Ok(())
    }
    /// Expire abandoned activities even when no management connection remains.
    fn retire_import(&self) -> Result<()> {
        let selected = self.selected.lock().map_err(|_| Error::Internal)?.clone();
        let now = self.clock.elapsed().as_millis() as u64;
        if let Some(selection) = selected.as_ref()
            && selection
                .lease
                .as_ref()
                .is_some_and(|lease| lease.expire(now))
        {
            selection.retiring.store(true, Ordering::Release);
            selection.runtime.shutdown();
            let Ok(_change) = self.selection_changes.enter() else {
                return Ok(());
            };
            // Another transition may have finished between the snapshot and
            // admission. Re-read the current owner before retiring anything.
            let mut selected = self.selected.lock().map_err(|_| Error::Internal)?.clone();
            let Some(selection) = selected
                .as_ref()
                .filter(|s| s.lease.as_ref().is_some_and(|lease| lease.expired(now)))
            else {
                return Ok(());
            };
            // Cancellation and closed sessions do not imply that the worker has exited.
            // Keep the listener responsive while it finishes native cleanup.
            if !selection.runtime.finished()? {
                return Ok(());
            }
            // Clear refuses draining/quarantined resources. Keep ownership until retired.
            Self::clear(&mut selected)?;
            *self.selected.lock().map_err(|_| Error::Internal)? = selected;
        }
        Ok(())
    }
    fn maintain(&self) {
        let _ = self.refresh_presence();
        let _ = self.retire_import();
        if let Ok(selected) = self.selected.try_lock()
            && let Some(selection) = selected.as_ref()
        {
            while let Some(audit) = selection.runtime.audit() {
                knightbus_core::diagnostics::info!(
                    "event=audit kind={:?} error={:?}",
                    audit.kind,
                    audit.error
                );
            }
        }
    }
    /// Serve bounded authenticated connections; clients never own this host's lifetime.
    pub fn serve(&self, listener: &Listener) -> Result<()> {
        let result = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            while !self.stop.is_cancelled() {
                self.maintain();
                workers.retain(|w: &std::thread::ScopedJoinHandle<'_, ()>| !w.is_finished());
                if workers.len() >= MAX_CONNECTIONS {
                    std::thread::sleep(CAPACITY_POLL);
                    continue;
                }
                match listener.accept() {
                    Ok(Some(connection)) => {
                        workers.push(scope.spawn(|| {
                            let _ = connection.serve(&self.stop, |caller, command, deadline| {
                                self.execute(caller, command, deadline)
                            });
                        }));
                    }
                    Ok(None) | Err(Error::Denied) => {}
                    Err(error) => {
                        self.stop.cancel();
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
        self.drain()?;
        result
    }
    fn drain(&self) -> Result<()> {
        self.pairing.lock().map_err(|_| Error::Internal)?.take();
        if let Some(s) = self.selected.lock().map_err(|_| Error::Internal)?.take() {
            s.runtime.shutdown();
            s.runtime.join()?;
        }
        Ok(())
    }
}
fn address(value: &str) -> Result<std::net::SocketAddr> {
    let address: std::net::SocketAddr = value.parse().map_err(|_| Error::Invalid)?;
    if address.port() == 0 || address.ip().is_multicast() {
        return Err(Error::Invalid);
    }
    Ok(address)
}
/// Encode a public certificate for text exchange.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
fn unhex(value: &str) -> Result<Vec<u8>> {
    if value.len() > security::MAX_CREDENTIAL_BYTES * HEX_DIGITS_PER_BYTE
        || !value.len().is_multiple_of(HEX_DIGITS_PER_BYTE)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid);
    }
    value
        .as_bytes()
        .as_chunks::<HEX_DIGITS_PER_BYTE>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| Error::Invalid)?, 16)
                .map_err(|_| Error::Invalid)
        })
        .collect()
}

#[cfg(test)]
mod tests;

/// An application-owned control host. No local endpoint is published. The
/// caller owns the state directory and controls which remote peers to admit.
pub struct EmbeddedHost {
    host: Arc<Service>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl EmbeddedHost {
    /// Open private, persistent application state. Start idle, without binding
    /// a network listener, attaching devices, or inheriting previous grants.
    pub fn open(state: &Path) -> Result<Self> {
        if !state.is_absolute() {
            return Err(Error::Invalid);
        }
        let mut service = Service::open(state)?;
        service.embedded = true;
        let host = Arc::new(service);
        let owner = host.clone();
        // Leases must expire even when the application's event loop stalls.
        let worker = std::thread::Builder::new()
            .name("knightbus-host".into())
            .spawn(move || {
                while !owner.stop.is_cancelled() {
                    owner.maintain();
                    std::thread::park_timeout(CAPACITY_POLL);
                }
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            host,
            worker: Some(worker),
        })
    }

    /// Execute locally with the authority of the embedding application.
    pub fn request(&mut self, command: Command, timeout_ms: u64) -> Result<Reply> {
        let now = self.host.clock.elapsed().as_millis() as u64;
        self.host.execute(
            crate::runtime::ADMIN,
            command,
            now.saturating_add(timeout_ms),
        )
    }

    /// Stop maintenance and wait for native resources to be released.
    pub fn close(&mut self) -> Result<()> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        self.host.shutdown();
        worker.thread().unpark();
        let result = worker.join().map_err(|_| Error::Internal);
        self.host.drain()?;
        result
    }
}
impl Drop for EmbeddedHost {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
