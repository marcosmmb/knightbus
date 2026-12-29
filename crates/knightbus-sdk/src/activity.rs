//! Application-owned forwarding activities over the existing control contract.
//! Callers authenticate peers out of band and drive renewal; no background task
//! can keep an activity alive after its application stops making progress.
pub mod application;
use crate::core::*;
use knightbus_transport::security;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Version of the optional activity facade, independent of the raw JSON facade.
pub const VERSION: u32 = 1;
/// Maximum duration of an individual management operation, including SDK pacing.
pub const MAX_TIMEOUT_MS: u64 = 3_000;
/// Renew early enough to allow bounded operations during multi-device setup.
pub const RENEW_INTERVAL_MS: u64 = 3_000;
const HEX_WIDTH: usize = 2;
/// Minimum interval between importer inventory refreshes; renewal is independent.
pub const DISCOVERY_INTERVAL: Duration = Duration::from_secs(3);
const TTL_MS: u64 = MAX_GRANT_LEASE_MS;

/// Public peer identity. Receiving this value alone does not authenticate a peer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Canonical lowercase hex DER certificate.
    pub certificate: String,
    /// Canonical lowercase full SHA-256 fingerprint.
    pub fingerprint: String,
}
impl Identity {
    /// Validate encoding, certificate syntax and fingerprint without enrolling it.
    pub fn validate(&self) -> Result<PeerId> {
        if self.certificate.is_empty()
            || self.certificate.len() > security::MAX_CREDENTIAL_BYTES * HEX_WIDTH
            || !self.certificate.len().is_multiple_of(HEX_WIDTH)
            || !self
                .certificate
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid);
        }
        let bytes = self
            .certificate
            .as_bytes()
            .as_chunks::<HEX_WIDTH>()
            .0
            .iter()
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| Error::Invalid)?, 16)
                    .map_err(|_| Error::Invalid)
            })
            .collect::<Result<Vec<_>>>()?;
        let peer = security::parse_fingerprint(&self.fingerprint)?;
        if security::display_fingerprint(peer) != self.fingerprint {
            return Err(Error::Invalid);
        }
        security::Peers::default().pair(bytes, peer)?;
        Ok(peer)
    }
}

/// Remembered device model at a stable physical selector; never an access grant.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// Stable device ID, encoded as decimal to preserve all 64 bits.
    pub id: String,
    /// Expected vendor at that selector.
    pub vendor: u16,
    /// Expected product at that selector.
    pub product: u16,
}

/// High-level commands; mutations are never automatically replayed.
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Prepare grants for explicitly selected devices and an authenticated peer.
    BeginExport {
        /// Identity authenticated by the application's separate trusted channel.
        peer: Identity,
        /// Explicit device selections.
        devices: Vec<Selection>,
        /// Local USB listener address.
        usb: String,
        /// Local control listener address.
        control: String,
    },
    /// Lease an idle importer; device attachments start on the next poll.
    BeginImport {
        /// Exporter authenticated by the application's separate trusted channel.
        peer: Identity,
        /// Remote USB address, bound to the authenticated application peer.
        usb: String,
        /// Remote management address, bound to the same peer.
        control: String,
    },
    /// Renew ownership and reconcile importer devices and session states.
    Poll {},
    /// Release only this activity; native retirement remains asynchronous.
    Stop {},
    /// Deliberately retire an idle prepared selection before switching roles.
    /// Refuses any active activity, grant or session; never revokes enrollment.
    ClearIdle {},
}

/// Decode a bounded activity request, rejecting trailing data and unknown fields.
pub fn request(bytes: &[u8]) -> Result<Request> {
    if bytes.is_empty() || bytes.len() > crate::json::MAX_BYTES {
        return Err(Error::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
}

/// Validate a bounded public identity without contacting the service.
pub fn validate_identity(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > crate::json::MAX_BYTES {
        return Err(Error::Invalid);
    }
    let identity: Identity = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    identity.validate().map(|_| ())
}

struct Context<'a> {
    call: &'a mut dyn FnMut(Command, u64) -> Result<Reply>,
    cancelled: &'a dyn Fn() -> bool,
    now: &'a dyn Fn() -> Instant,
    timeout: u64,
}
impl Context<'_> {
    fn request(&mut self, command: Command) -> Result<Reply> {
        if (self.cancelled)() {
            return Err(Error::Cancelled);
        }
        (self.call)(command, self.timeout)
    }
}
struct Grant {
    key: DeviceKey,
    renewed: Instant,
}
struct State {
    token: u64,
    stopping: bool,
    peer: PeerId,
    identity: Identity,
    importer: Option<Instant>,
    grants: Vec<Grant>,
    attempted: Vec<DeviceId>,
    sessions: Vec<Session>,
    observation_errors: Vec<Value>,
    discovered: Option<Instant>,
}
impl State {
    fn renew(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        export_budget(self.grants.len(), ctx.timeout)?;
        if let Some(renewed) = &mut self.importer
            && due(*renewed, ctx)?
        {
            let started = (ctx.now)();
            ctx.request(Command::Host(host::Request::RenewImport {
                token: self.token.to_string(),
                ttl_ms: TTL_MS,
            }))?;
            *renewed = started;
        }
        // Renew the whole group once any grant is due. Selectively renewing
        // later entries can leave an earlier skipped grant behind a full pass.
        let renew = self.grants.iter().try_fold(false, |renew, grant| {
            Ok::<_, Error>(due(grant.renewed, ctx)? || renew)
        })?;
        if renew {
            // Validate the complete pass before dispatching its first mutation.
            for (index, grant) in self.grants.iter().enumerate() {
                let age = (ctx.now)().saturating_duration_since(grant.renewed);
                let budget = Duration::from_millis(ctx.timeout * (index as u64 + 1));
                if age + budget >= Duration::from_millis(TTL_MS) {
                    return Err(Error::Deadline);
                }
            }
            for grant in &mut self.grants {
                let started = (ctx.now)();
                ctx.request(Command::RenewGrant {
                    device: grant.key,
                    peer: self.peer,
                    token: self.token,
                    ttl_ms: TTL_MS,
                })?;
                grant.renewed = started;
            }
        }
        Ok(())
    }
    fn request(&mut self, ctx: &mut Context<'_>, command: Command) -> Result<Reply> {
        self.renew(ctx)?;
        ctx.request(command)
    }
    fn stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // Retain only unacknowledged ownership for explicit cleanup retry.
        // All releases share one budget, including reconnect/negotiation.
        self.stopping = true;
        let end = (ctx.now)() + Duration::from_millis(ctx.timeout);
        let mut release = |command| {
            let remaining = end.saturating_duration_since((ctx.now)()).as_millis() as u64;
            if remaining == 0 {
                return Err(Error::Deadline);
            }
            (ctx.call)(command, remaining).map(|_| ())
        };
        let mut error = None;
        if self.importer.is_some() {
            match release(Command::Host(host::Request::ReleaseImport {
                token: self.token.to_string(),
            })) {
                Ok(()) => self.importer = None,
                Err(e) => error = Some(e),
            }
        }
        self.grants.retain(|grant| {
            match release(Command::ReleaseGrant {
                device: grant.key,
                peer: self.peer,
                token: self.token,
            }) {
                // A missing physical generation cannot retain a usable grant.
                // This is definitive cleanup, not an ambiguous transport failure.
                Ok(()) | Err(Error::NotFound) => false,
                Err(e) => {
                    error.get_or_insert(e);
                    true
                }
            }
        });
        error.map_or(Ok(()), Err)
    }
    fn poll(&mut self, ctx: &mut Context<'_>) -> Result<Value> {
        if self.stopping {
            return Err(Error::State);
        }
        self.renew(ctx)?;
        if self.importer.is_some() {
            self.observation_errors.clear();
            for index in 0..self.sessions.len() {
                let id = self.sessions[index].id;
                match self.request(ctx, Command::Status(id)) {
                    Ok(Reply::Session(session)) => self.sessions[index] = session,
                    Err(error @ (Error::Unavailable | Error::NotFound)) => {
                        // An observation failure does not establish that native
                        // ownership ended. Preserve the last known session.
                        self.observation_errors.push(json!({
                            "operation":"status", "session":id.serial.to_string(),
                            "error":error as u16
                        }));
                    }
                    Err(error) => return Err(error),
                    _ => return Err(Error::Invalid),
                }
            }
            if self.attempted.len() >= MAX_IMPORT_ATTACHMENTS
                || self.discovered.is_some_and(|last| {
                    (ctx.now)().saturating_duration_since(last) < DISCOVERY_INTERVAL
                })
            {
                return self.snapshot();
            }
            self.discovered = Some((ctx.now)());
            let inventory = match self.request(ctx, Command::List) {
                Ok(Reply::Devices(devices)) => devices,
                Err(error @ (Error::Unavailable | Error::Denied | Error::NotFound)) => {
                    self.observation_errors
                        .push(json!({"operation":"list", "error":error as u16}));
                    vec![]
                }
                Err(error) => return Err(error),
                _ => return Err(Error::Invalid),
            };
            for device in inventory {
                if self.attempted.len() >= MAX_IMPORT_ATTACHMENTS
                    || device.busy
                    || self.attempted.contains(&device.key.id)
                {
                    continue;
                }
                match self.request(ctx, Command::Attach(vec![device.key])) {
                    Ok(Reply::Session(session)) => {
                        self.attempted.push(device.key.id);
                        self.sessions.push(session);
                    }
                    // These errors definitively reject admission. A later poll
                    // refreshes the key and policy before trying again. Never
                    // replay an ambiguous timeout or transport failure.
                    Err(error @ (Error::NotFound | Error::Exhausted)) => {
                        self.observation_errors.push(json!({
                            "operation":"attach", "device":device.key.id.0.to_string(),
                            "error":error as u16
                        }));
                    }
                    Err(error) => return Err(error),
                    _ => return Err(Error::Invalid),
                }
            }
        }
        self.snapshot()
    }
    fn snapshot(&self) -> Result<Value> {
        let sessions = self
            .sessions
            .iter()
            .cloned()
            .map(|s| {
                let value: Value = serde_json::from_slice(&crate::json::reply(Reply::Session(s))?)
                    .map_err(|_| Error::Internal)?;
                Ok(value["session"].clone())
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(
            json!({"active":true, "identity":self.identity, "sessions":sessions, "observation_errors":self.observation_errors}),
        )
    }
}
fn export_budget(devices: usize, timeout: u64) -> Result<()> {
    if RENEW_INTERVAL_MS + (devices as u64 + 1) * timeout >= TTL_MS {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn due(renewed: Instant, ctx: &Context<'_>) -> Result<bool> {
    let elapsed = (ctx.now)().saturating_duration_since(renewed);
    if elapsed + Duration::from_millis(ctx.timeout) >= Duration::from_millis(TTL_MS) {
        return Err(Error::Deadline);
    }
    Ok(elapsed >= Duration::from_millis(RENEW_INTERVAL_MS))
}

struct Preflight {
    identity: Identity,
    physical: Vec<host::Physical>,
    inspected: std::collections::BTreeMap<String, DeviceKey>,
}

fn preflight(
    selections: Option<&[Selection]>,
    storage_registry: Option<&str>,
    ctx: &mut Context<'_>,
) -> Result<Preflight> {
    if let Some(devices) = selections {
        if devices.is_empty() || devices.len() > MAX_IMPORT_ATTACHMENTS {
            return Err(Error::Invalid);
        }
        // Reserve one operation after the renewal interval plus a full
        // renewal pass. Reject impossible budgets before pairing or capture.
        export_budget(devices.len(), ctx.timeout)?;
        let mut ids = std::collections::BTreeSet::new();
        for selection in devices {
            let id = crate::config::number(&selection.id)?;
            if !ids.insert(id) {
                return Err(Error::Invalid);
            }
        }
    }
    let Reply::Host(host::Reply::Status(status)) =
        ctx.request(Command::Host(host::Request::Status))?
    else {
        return Err(Error::Invalid);
    };
    let identity = Identity {
        certificate: status.certificate,
        fingerprint: status.fingerprint,
    };
    identity.validate()?;
    if selections.is_some() {
        if !status.exporter {
            return Err(Error::Unsupported);
        }
        if !status.grant_leases {
            return Err(Error::Version);
        }
        if !status.capture_ready {
            return Err(Error::Denied);
        }
        if status.role == host::Role::Importer {
            return Err(Error::State);
        }
    } else {
        if !status.importer {
            return Err(Error::Unsupported);
        }
        if status.role != host::Role::Idle {
            return Err(Error::State);
        }
    }
    // Validate all selections before publishing persistent peer enrollment.
    // Native setup still validates each physical generation when it opens it.
    let mut inspected = std::collections::BTreeMap::new();
    let physical = if let Some(selections) = selections {
        let Reply::Host(host::Reply::Physical(physical)) =
            ctx.request(Command::Host(host::Request::Physical))?
        else {
            return Err(Error::Invalid);
        };
        let mut selected = Vec::with_capacity(selections.len());
        let mut consent = storage_registry;
        for selection in selections {
            let device = physical
                .iter()
                .find(|device| {
                    device.id == selection.id
                        && device.vendor == selection.vendor
                        && device.product == selection.product
                })
                .ok_or(Error::NotFound)?;
            let Reply::Inspection(descriptors) =
                ctx.request(Command::Host(host::Request::Inspect {
                    registry: device.registry.clone(),
                }))?
            else {
                return Err(Error::Invalid);
            };
            inspected.insert(selection.id.clone(), descriptors.key);
            selected.push(device.clone());
            if descriptors.is_storage() {
                // Never infer consent from a remembered model, USB port or disk name.
                let approved = consent.take().ok_or(Error::Unsupported)?;
                if approved != device.registry
                    || descriptors.key.id.0 != crate::config::number(&device.id)?
                {
                    return Err(Error::NotFound);
                }
            }
        }
        if consent.is_some() {
            return Err(Error::NotFound);
        }
        selected
    } else {
        vec![]
    };
    Ok(Preflight {
        identity,
        physical,
        inspected,
    })
}

struct Prepared {
    inspected: std::collections::BTreeMap<String, DeviceKey>,
    storage: Option<(String, platform::StoragePlan)>,
}

/// One application activity per serialized SDK handle. Drop does not issue I/O;
/// callers stop explicitly, with daemon-enforced lease expiry as crash cleanup.
#[derive(Default)]
pub struct Activity {
    prepared: Option<Prepared>,
    state: Option<State>,
}
impl Activity {
    /// Execute using relative, bounded control calls. Cancellation is sampled
    /// between calls, never under engine locks. Any workflow failure releases
    /// owned resources without replaying the failed mutation.
    pub fn execute(
        &mut self,
        request: Request,
        timeout_ms: u64,
        call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>> {
        self.execute_at(request, timeout_ms, call, cancelled, &Instant::now)
    }
    fn execute_at(
        &mut self,
        request: Request,
        timeout: u64,
        call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
        cancelled: &dyn Fn() -> bool,
        now: &dyn Fn() -> Instant,
    ) -> Result<Vec<u8>> {
        if timeout == 0 || timeout > MAX_TIMEOUT_MS {
            return Err(Error::Invalid);
        }
        let mut ctx = Context {
            call,
            cancelled,
            now,
            timeout,
        };
        let stopping = matches!(request, Request::Stop {});
        if !stopping && self.state.as_ref().is_some_and(|state| state.stopping) {
            return Err(Error::State);
        }
        let result = match request {
            Request::Stop {} => self.stop(&mut ctx).map(|()| json!({"active":false})),
            Request::ClearIdle {} => {
                if self.state.is_some() {
                    return Err(Error::State);
                }
                ctx.request(Command::Host(host::Request::Clear))
                    .map(|_| json!({"active":false}))
            }
            Request::Poll {} => match self.state.as_mut() {
                Some(state) => state.poll(&mut ctx),
                None => Err(Error::State),
            },
            request => {
                if self.state.is_some() {
                    return Err(Error::State);
                }
                self.begin(request, &mut ctx)
            }
        };
        match result {
            Ok(value) if !(ctx.cancelled)() => {
                serde_json::to_vec(&value).map_err(|_| Error::Internal)
            }
            result => {
                if !stopping {
                    let _ = self.stop(&mut ctx);
                }
                Err(result.err().unwrap_or(Error::Cancelled))
            }
        }
    }
    fn stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        self.prepared = None;
        if let Some(state) = self.state.as_mut() {
            state.stop(ctx)?;
            self.state = None;
        }
        Ok(())
    }
    fn begin(&mut self, request: Request, ctx: &mut Context<'_>) -> Result<Value> {
        let prepared = self.prepared.take();
        let (peer, usb, control, selections) = match request {
            Request::BeginExport {
                peer,
                usb,
                control,
                devices,
            } => (peer, usb, control, Some(devices)),
            Request::BeginImport { peer, usb, control } => (peer, usb, control, None),
            _ => return Err(Error::Invalid),
        };
        let peer_id = peer.validate()?;
        for address in [&usb, &control] {
            let address: std::net::SocketAddr = address.parse().map_err(|_| Error::Invalid)?;
            if address.port() == 0
                || address.ip().is_multicast()
                || (selections.is_none() && address.ip().is_unspecified())
            {
                return Err(Error::Invalid);
            }
        }
        let (expected, storage) = match prepared {
            Some(p) => (Some(p.inspected), p.storage),
            None => (None, None),
        };
        let storage_registry = storage.as_ref().map(|(registry, _)| registry.as_str());
        let Preflight {
            identity,
            physical,
            inspected,
        } = preflight(selections.as_deref(), storage_registry, ctx)?;
        if expected.is_some_and(|keys| inspected != keys) {
            return Err(Error::NotFound);
        }
        // A device already prepared by another session has no binding to
        // this consent. Never adopt it or change its volumes.
        let storage_registry = if let Some((registry, plan)) = storage {
            let id = physical
                .iter()
                .find(|p| p.registry == registry)
                .ok_or(Error::NotFound)?;
            let id = DeviceId(crate::config::number(&id.id)?);
            let Reply::Devices(inventory) = ctx.request(Command::List)? else {
                return Err(Error::Invalid);
            };
            if inventory.iter().any(|device| device.key.id == id) {
                return Err(Error::State);
            }
            plan.apply(ctx.cancelled)?;
            Some(registry)
        } else {
            None
        };
        let storage_registry = storage_registry.as_deref();
        ctx.request(Command::Host(host::Request::Pair {
            certificate: peer.certificate,
            fingerprint: peer.fingerprint.clone(),
        }))?;
        self.state = Some(State {
            token: security::epoch()?,
            stopping: false,
            peer: peer_id,
            identity,
            importer: None,
            grants: vec![],
            attempted: vec![],
            sessions: vec![],
            observation_errors: vec![],
            discovered: None,
        });
        let state = self.state.as_mut().ok_or(Error::Internal)?;
        if let Some(selections) = selections {
            for selection in selections {
                let device = physical
                    .iter()
                    .find(|d| {
                        d.id == selection.id
                            && d.vendor == selection.vendor
                            && d.product == selection.product
                    })
                    .ok_or(Error::NotFound)?;
                let id = DeviceId(crate::config::number(&device.id)?);
                let mut key = None;
                let Reply::Devices(inventory) = state.request(ctx, Command::List)? else {
                    return Err(Error::Invalid);
                };
                if let Some(existing) = inventory.iter().find(|d| d.key.id == id) {
                    if existing.shared
                        || existing.busy
                        || storage_registry == Some(device.registry.as_str())
                    {
                        return Err(Error::State);
                    }
                    state.request(
                        ctx,
                        Command::Host(host::Request::CheckExport {
                            usb: usb.clone(),
                            control: control.clone(),
                        }),
                    )?;
                    key = Some(existing.key);
                }
                if key.is_none() {
                    state.request(
                        ctx,
                        Command::Host(host::Request::Export {
                            registry: device.registry.clone(),
                            usb: usb.clone(),
                            control: control.clone(),
                            capture: true,
                            storage_unmounted: storage_registry == Some(device.registry.as_str()),
                            announce: false,
                        }),
                    )?;
                    let Reply::Devices(inventory) = state.request(ctx, Command::List)? else {
                        return Err(Error::Invalid);
                    };
                    key = inventory.iter().find(|d| d.key.id == id).map(|d| d.key);
                }
                let key = key.ok_or(Error::NotFound)?;
                let Reply::Inspection(current) = state.request(
                    ctx,
                    Command::Host(host::Request::Inspect {
                        registry: device.registry.clone(),
                    }),
                )?
                else {
                    return Err(Error::Invalid);
                };
                if inspected.get(&selection.id) != Some(&current.key)
                    || current.key.id != key.id
                    || current.is_storage() != (storage_registry == Some(device.registry.as_str()))
                {
                    return Err(Error::State);
                }
                state.renew(ctx)?;
                // Record before dispatch: a lost response does not prove that
                // the daemon failed to create the grant.
                state.grants.push(Grant {
                    key,
                    renewed: (ctx.now)(),
                });
                ctx.request(Command::LeaseGrant {
                    device: key,
                    peer: peer_id,
                    token: state.token,
                    ttl_ms: TTL_MS,
                })?;
            }
        } else {
            state.importer = Some((ctx.now)());
            ctx.request(Command::Host(host::Request::LeaseImport {
                fingerprint: peer.fingerprint,
                usb,
                control,
                token: state.token.to_string(),
                ttl_ms: TTL_MS,
            }))?;
        }
        state.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn identity() -> Identity {
        let id = security::Identity::generate().unwrap();
        Identity {
            certificate: crate::service::hex(id.certificate()),
            fingerprint: security::display_fingerprint(id.peer()),
        }
    }
    fn status() -> host::Status {
        let id = identity();
        host::Status {
            certificate: id.certificate,
            fingerprint: id.fingerprint,
            peers: vec![],
            exporter: true,
            importer: true,
            discovery: false,
            pin_pairing: false,
            grant_leases: true,
            process_id: 0,
            capture_ready: true,
            storage_consent_ready: false,
            driver: None,
            role: host::Role::Idle,
            selection: String::new(),
            guidance: String::new(),
        }
    }
    fn device(id: u64) -> DeviceInfo {
        DeviceInfo {
            name: None,
            key: DeviceKey {
                id: DeviceId(id),
                generation: 1,
            },
            busy: false,
            shared: false,
            vendor: 123,
            product: 456,
            speed: 3,
            class: 0,
        }
    }
    fn physical(id: u64) -> host::Physical {
        host::Physical {
            id: id.to_string(),
            registry: id.to_string(),
            vendor: 123,
            product: 456,
            name: None,
        }
    }
    fn selection(id: u64) -> Selection {
        Selection {
            id: id.to_string(),
            vendor: 123,
            product: 456,
        }
    }
    fn descriptors(key: DeviceKey, storage: bool) -> Device {
        Device {
            key,
            wire: usbip::Device {
                path: usbip::WireString::new(b"/test/device").unwrap(),
                bus_id: key.id.bus_id(),
                bus_number: 1,
                device_number: 1,
                speed: 3,
                vendor_id: 123,
                product_id: 456,
                device_bcd: 0x100,
                class: 0,
                subclass: 0,
                protocol: 0,
                configuration: 1,
                configurations: 1,
                interfaces: 1,
            },
            configurations: vec![Configuration {
                value: 1,
                interfaces: vec![Interface {
                    number: 0,
                    alternate: 0,
                    class: usbip::Interface {
                        class: if storage {
                            topology::CLASS_MASS_STORAGE
                        } else {
                            3
                        },
                        subclass: 0,
                        protocol: 0,
                    },
                    endpoints: vec![],
                }],
            }],
        }
    }
    struct Fake {
        calls: Vec<Command>,
        status: host::Status,
        devices: Vec<DeviceInfo>,
        physical: Vec<host::Physical>,
        fail: Option<&'static str>,
        storage: bool,
        replug: bool,
        absent_grants: bool,
        cancelled: Cell<bool>,
        cancel_at: Option<&'static str>,
        clock: Cell<Instant>,
        cost: Duration,
        state: SessionState,
        session_error: Option<Error>,
        endpoints: Option<(String, String)>,
        check_expiry: bool,
        leases: std::collections::BTreeMap<DeviceId, Instant>,
    }
    fn operation(command: &Command) -> &'static str {
        match command {
            Command::Host(host::Request::Status) => "host_status",
            Command::Host(host::Request::Clear) => "clear",
            Command::Host(host::Request::Pair { .. }) => "pair",
            Command::Host(host::Request::LeaseImport { .. }) => "lease_import",
            Command::Host(host::Request::RenewImport { .. }) => "renew_import",
            Command::Host(host::Request::ReleaseImport { .. }) => "release_import",
            Command::Host(host::Request::Physical) => "physical",
            Command::Host(host::Request::Inspect { .. }) => "inspect",
            Command::Host(host::Request::Export { .. }) => "export",
            Command::Host(host::Request::CheckExport { .. }) => "check_export",
            Command::LeaseGrant { .. } => "lease_grant",
            Command::RenewGrant { .. } => "renew_grant",
            Command::ReleaseGrant { .. } => "release_grant",
            Command::List => "list",
            Command::Attach(_) => "attach",
            Command::Status(_) => "status",
            _ => panic!("unexpected activity command: {command:?}"),
        }
    }
    impl Default for Fake {
        fn default() -> Self {
            Self {
                calls: vec![],
                status: status(),
                devices: vec![],
                physical: vec![physical(1)],
                fail: None,
                storage: false,
                replug: false,
                absent_grants: false,
                cancelled: Cell::new(false),
                cancel_at: None,
                clock: Cell::new(Instant::now()),
                cost: Duration::ZERO,
                state: SessionState::Active,
                session_error: None,
                endpoints: None,
                check_expiry: false,
                leases: Default::default(),
            }
        }
    }
    impl Fake {
        fn call(&mut self, command: Command, _: u64) -> Result<Reply> {
            let op = operation(&command);
            self.calls.push(command.clone());
            self.clock.set(self.clock.get() + self.cost);
            if self.check_expiry {
                assert!(self.leases.values().all(|end| self.clock.get() < *end));
            }
            if self.cancel_at == Some(op) {
                self.cancelled.set(true);
            }
            if self.fail == Some(op) {
                return Err(Error::Unavailable);
            }
            if self.absent_grants
                && matches!(
                    command,
                    Command::RenewGrant { .. } | Command::ReleaseGrant { .. }
                )
            {
                return Err(Error::NotFound);
            }
            match command {
                Command::Host(host::Request::Status) => {
                    Ok(Reply::Host(host::Reply::Status(self.status.clone())))
                }
                Command::Host(host::Request::Clear) => {
                    if !self.leases.is_empty() {
                        return Err(Error::State);
                    }
                    self.devices.clear();
                    self.endpoints = None;
                    self.status.role = host::Role::Idle;
                    Ok(Reply::Done)
                }
                Command::Host(host::Request::Physical) => {
                    Ok(Reply::Host(host::Reply::Physical(self.physical.clone())))
                }
                Command::Host(host::Request::Inspect { registry }) => {
                    if self.replug && self.count("inspect") > 1 {
                        return Err(Error::NotFound);
                    }
                    let id = registry.parse().map_err(|_| Error::NotFound)?;
                    if !self.physical.iter().any(|d| d.registry == registry) {
                        return Err(Error::NotFound);
                    }
                    Ok(Reply::Inspection(Box::new(descriptors(
                        device(id).key,
                        self.storage,
                    ))))
                }
                Command::Host(host::Request::Export {
                    registry,
                    usb,
                    control,
                    ..
                }) => {
                    self.endpoints = Some((usb, control));
                    self.devices.push(device(registry.parse().unwrap()));
                    Ok(Reply::Done)
                }
                Command::Host(host::Request::CheckExport { usb, control }) => {
                    if self.endpoints.as_ref() != Some(&(usb, control)) {
                        return Err(Error::State);
                    }
                    Ok(Reply::Done)
                }
                Command::LeaseGrant { device, ttl_ms, .. }
                | Command::RenewGrant { device, ttl_ms, .. } => {
                    self.leases
                        .insert(device.id, self.clock.get() + Duration::from_millis(ttl_ms));
                    Ok(Reply::Done)
                }
                Command::ReleaseGrant { device, .. } => {
                    self.leases.remove(&device.id);
                    Ok(Reply::Done)
                }
                Command::List => Ok(Reply::Devices(self.devices.clone())),
                Command::Attach(_) | Command::Status(_) => Ok(Reply::Session(Session {
                    id: SessionId {
                        epoch: 1,
                        serial: self.count("attach") as u64,
                    },
                    peer: PeerId([0; 32]),
                    devices: vec![],
                    state: self.state,
                    error: self.session_error,
                })),
                _ => Ok(Reply::Done),
            }
        }
        fn count(&self, op: &str) -> usize {
            self.calls.iter().filter(|c| operation(c) == op).count()
        }
        fn run(&mut self, activity: &mut Activity, request: Request) -> Result<Value> {
            self.run_with_timeout(activity, request, 2000)
        }
        fn run_with_timeout(
            &mut self,
            activity: &mut Activity,
            request: Request,
            timeout: u64,
        ) -> Result<Value> {
            // Share only the simulated clock and cancellation cells with the call closure.
            let clock = Cell::new(self.clock.get());
            let cancelled = Cell::new(self.cancelled.get());
            let result = activity.execute_at(
                request,
                timeout,
                &mut |command, timeout| {
                    let result = self.call(command, timeout);
                    clock.set(self.clock.get());
                    cancelled.set(self.cancelled.get());
                    result
                },
                &|| cancelled.get(),
                &|| clock.get(),
            );
            result.map(|bytes| serde_json::from_slice(&bytes).unwrap())
        }
    }
    fn import() -> Request {
        Request::BeginImport {
            peer: identity(),
            usb: "[2001:db8::1]:3337".into(),
            control: "[2001:db8::1]:3338".into(),
        }
    }
    fn export(ids: &[u64]) -> Request {
        Request::BeginExport {
            peer: identity(),
            devices: ids.iter().copied().map(selection).collect(),
            usb: "0.0.0.0:3337".into(),
            control: "0.0.0.0:3338".into(),
        }
    }
    #[test]
    fn picker_cache_expires_on_replacement_disappearance_and_explicit_checks() {
        use application::{Application, Role};
        let mut fake = Fake::default();
        let mut app = Application::new(Role::Inventory, true);
        let refresh = |app: &mut Application, fake: &mut Fake| {
            app.inventory(&mut |c, t| fake.call(c, t))
                .map(|rows| rows.into_iter().map(|r| r.selectable).collect::<Vec<_>>())
        };
        assert_eq!(refresh(&mut app, &mut fake).unwrap(), [true]);
        assert_eq!(refresh(&mut app, &mut fake).unwrap(), [true]);
        assert_eq!(fake.count("inspect"), 1);
        fake.storage = true;
        fake.physical[0].registry = "2".into();
        assert_eq!(refresh(&mut app, &mut fake).unwrap(), [false]);
        fake.physical.clear();
        assert!(refresh(&mut app, &mut fake).unwrap().is_empty());
        fake.physical.push(physical(1));
        assert_eq!(refresh(&mut app, &mut fake).unwrap(), [false]);
        assert_eq!(fake.count("inspect"), 3);
        fake.storage = false;
        assert_eq!(
            app.execute(
                &mut Activity::default(),
                br#"{"operation":"inspect","registry":"1"}"#,
                &mut |c, t| fake.call(c, t),
                &|| false
            )
            .unwrap(),
            b"true"
        );
        assert_eq!(refresh(&mut app, &mut fake).unwrap(), [true]);
        assert_eq!(fake.count("lease_grant"), 0);
    }

    #[test]
    fn picker_retries_transient_failures_and_propagates_host_errors() {
        use application::{Application, Role};
        for error in [
            Error::Denied,
            Error::NotFound,
            Error::State,
            Error::Unsupported,
            Error::Unavailable,
        ] {
            let mut app = Application::new(Role::Inventory, true);
            let mut fake = Fake::default();
            let result = app.inventory(&mut |c, t| {
                if operation(&c) == "inspect" {
                    Err(error)
                } else {
                    fake.call(c, t)
                }
            });
            if error == Error::Unavailable {
                assert!(matches!(result, Err(Error::Unavailable)));
            } else {
                assert!(!result.unwrap()[0].selectable);
            }
            assert!(app.inventory(&mut |c, t| fake.call(c, t)).unwrap()[0].selectable);
        }
    }

    #[test]
    fn managed_poll_reports_only_new_attachments_and_changed_errors() {
        use application::{Application, Role};
        let mut app = Application::new(Role::Import, false);
        let mut activity = Activity::default();
        let mut fake = Fake {
            devices: vec![device(1)],
            ..Default::default()
        };
        fake.run(&mut activity, import()).unwrap();
        let mut poll = |fake: &mut Fake| {
            app.poll(&mut activity, &mut |c, t| fake.call(c, t), &|| false)
                .unwrap()
        };
        assert_eq!(poll(&mut fake), [application::DeviceEvent::Attached]);
        assert!(poll(&mut fake).is_empty());
        fake.session_error = Some(Error::Denied);
        assert_eq!(
            poll(&mut fake),
            [application::DeviceEvent::Failed(Error::Denied as u16)]
        );
        assert!(poll(&mut fake).is_empty());
        fake.run(&mut activity, Request::Stop {}).unwrap();
    }

    #[test]
    fn device_class_alone_requires_storage_approval() {
        let mut device = descriptors(device(1).key, false);
        assert!(!device.is_storage());
        device.wire.class = topology::CLASS_MASS_STORAGE;
        assert!(device.is_storage());
        let json = crate::json::reply(Reply::Inspection(Box::new(device))).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&json).unwrap()["storage"],
            true
        );
    }

    #[test]
    fn storage_approval_is_checked_before_unmount_and_consumed_on_failure() {
        for scenario in [
            "wrong_registry",
            "wrong_class",
            "replacement",
            "existing",
            "busy",
            "approved",
        ] {
            let mut fake = Fake {
                storage: scenario != "wrong_class",
                ..Default::default()
            };
            let unmounted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let event = unmounted.clone();
            let plan = platform::StoragePlan::new(
                1,
                || Ok(1),
                move |_, _| {
                    event.store(true, std::sync::atomic::Ordering::Relaxed);
                    if scenario == "busy" {
                        Err(Error::Denied)
                    } else {
                        Ok(())
                    }
                },
            );
            let mut activity = Activity {
                prepared: Some(Prepared {
                    inspected: [("1".to_owned(), device(1).key)].into(),
                    storage: Some(("1".into(), plan)),
                }),
                ..Default::default()
            };
            if scenario == "existing" {
                fake.devices.push(device(1));
            }
            if scenario == "wrong_registry" {
                fake.physical[0].registry = "2".into();
            }
            if scenario == "replacement" {
                activity
                    .prepared
                    .as_mut()
                    .unwrap()
                    .inspected
                    .get_mut("1")
                    .unwrap()
                    .generation += 1;
            }
            let result = activity.begin(
                export(&[1]),
                &mut Context {
                    call: &mut |c, t| fake.call(c, t),
                    cancelled: &|| false,
                    now: &Instant::now,
                    timeout: 1000,
                },
            );
            let unmounted = unmounted.load(std::sync::atomic::Ordering::Relaxed);
            assert!(activity.prepared.is_none());
            assert_eq!(unmounted, matches!(scenario, "busy" | "approved"));
            if scenario == "approved" {
                result.unwrap();
                assert!(fake.calls.iter().any(|c| matches!(
                    c,
                    Command::Host(host::Request::Export {
                        storage_unmounted: true,
                        ..
                    })
                )));
                assert_eq!(fake.count("lease_grant"), 1);
                fake.run(&mut activity, Request::Stop {}).unwrap();
                assert_eq!(fake.count("release_grant"), 1);
                assert_eq!(
                    fake.run(&mut activity, export(&[1])),
                    Err(Error::Unsupported)
                );
            } else {
                assert_eq!(
                    result,
                    Err(match scenario {
                        "busy" => Error::Denied,
                        "existing" => Error::State,
                        _ => Error::NotFound,
                    })
                );
                assert_eq!(fake.count("pair"), 0);
                assert_eq!(fake.count("export"), 0);
                assert_eq!(fake.count("lease_grant"), 0);
            }
        }
    }

    #[test]
    fn one_drive_approval_never_authorizes_a_second_storage_device() {
        let mut fake = Fake {
            storage: true,
            physical: vec![physical(1), physical(2)],
            ..Default::default()
        };
        let mut ctx = Context {
            call: &mut |c, t| fake.call(c, t),
            cancelled: &|| false,
            now: &Instant::now,
            timeout: 1000,
        };
        assert!(matches!(
            preflight(Some(&[selection(1), selection(2)]), Some("1"), &mut ctx),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn managed_export_checks_consent_and_generation_before_pairing() {
        use application::{Application, Role};
        let prepare =
            br#"{"operation":"prepare","devices":[{"id":"1","vendor":123,"product":456}]}"#;
        let begin=serde_json::to_vec(&json!({"operation":"begin","peer":identity(),"address":"0.0.0.0","usb":3337,"control":3338})).unwrap();
        let mut fake = Fake {
            storage: true,
            ..Default::default()
        };
        let mut app = Application::new(Role::Export, false);
        let mut activity = Activity::default();
        let run = |app: &mut Application,
                   activity: &mut Activity,
                   fake: &mut Fake,
                   data: &[u8],
                   cancelled: bool| {
            app.execute(activity, data, &mut |c, t| fake.call(c, t), &|| cancelled)
        };
        assert_eq!(
            run(&mut app, &mut activity, &mut fake, prepare, false),
            Err(Error::Unsupported)
        );
        assert_eq!(
            run(&mut app, &mut activity, &mut fake, &begin, false),
            Err(Error::State)
        );
        fake.storage = false;
        assert_eq!(
            run(&mut app, &mut activity, &mut fake, prepare, true),
            Err(Error::Cancelled)
        );
        let identity = run(&mut app, &mut activity, &mut fake, prepare, false).unwrap();
        validate_identity(&identity).unwrap();
        fake.physical[0].registry = "2".into();
        assert_eq!(
            run(&mut app, &mut activity, &mut fake, &begin, false),
            Err(Error::NotFound)
        );
        assert_eq!(fake.count("pair"), 0);
        assert_eq!(fake.count("lease_grant"), 0);
    }

    #[test]
    fn managed_import_leases_only_after_validated_begin() {
        use application::{Application, Role};
        let mut fake = Fake::default();
        let mut app = Application::new(Role::Import, false);
        let mut activity = Activity::default();
        let mut begin = json!({"operation":"begin","peer":identity(),"address":"invalid","usb":3337,"control":3338});
        let mut run = |command: &Value| {
            app.execute(
                &mut activity,
                &serde_json::to_vec(command).unwrap(),
                &mut |c, t| fake.call(c, t),
                &|| false,
            )
        };
        assert_eq!(run(&begin), Err(Error::Invalid));
        assert_eq!(run(&json!({"operation":"devices"})), Err(Error::State));
        begin["address"] = json!("2001:db8::1");
        validate_identity(&run(&begin).unwrap()).unwrap();
        assert_eq!(run(&json!({"operation":"poll"})).unwrap(), b"[]");
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert_eq!(fake.count("pair"), 1);
        assert_eq!(fake.count("release_import"), 1);
    }

    #[test]
    fn identity_checks_canonical_encoding_der_fingerprint_and_bounds() {
        let good = identity();
        good.validate().unwrap();
        let mut extra = serde_json::to_value(&good).unwrap();
        extra["unexpected"] = json!(true);
        assert_eq!(
            validate_identity(&serde_json::to_vec(&extra).unwrap()),
            Err(Error::Invalid)
        );
        let mut nested = json!({"operation":"begin_import","peer":good,"usb":"127.0.0.1:3337","control":"127.0.0.1:3338"});
        nested["peer"] = extra;
        assert!(matches!(
            request(&serde_json::to_vec(&nested).unwrap()),
            Err(Error::Invalid)
        ));
        for field in ["certificate", "fingerprint"] {
            for value in [
                "".to_string(),
                "aa".into(),
                "ZZ".into(),
                "a".into(),
                "0".repeat(64),
                "0".repeat(security::MAX_CREDENTIAL_BYTES * 2 + 2),
            ] {
                let mut bad = good.clone();
                if field == "certificate" {
                    bad.certificate = value;
                } else {
                    bad.fingerprint = value;
                }
                assert!(bad.validate().is_err());
            }
        }
        let mut der = security::Identity::generate()
            .unwrap()
            .certificate()
            .to_vec();
        der.push(0);
        let bad = Identity {
            certificate: crate::service::hex(&der),
            fingerprint: security::display_fingerprint(security::fingerprint(&der)),
        };
        assert!(bad.validate().is_err());
        assert!(validate_identity(b"{}").is_err());
        assert!(request(br#"{"operation":"poll","extra":true}"#).is_err());
        assert!(request(br#"{"operation":"poll"}{}"#).is_err());
        assert!(request(&vec![b' '; crate::json::MAX_BYTES + 1]).is_err());
    }
    #[test]
    fn importer_pairs_reserves_and_releases_only_original_token() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        let result = fake.run(&mut activity, import()).unwrap();
        assert_eq!(result["identity"]["fingerprint"], fake.status.fingerprint);
        assert_eq!(fake.count("attach"), 0);
        let token = match &fake.calls[2] {
            Command::Host(host::Request::LeaseImport { token, usb, .. }) => {
                assert_eq!(usb, "[2001:db8::1]:3337");
                token.clone()
            }
            _ => panic!(),
        };
        assert_ne!(token, "0");
        assert_eq!(fake.run(&mut activity, import()), Err(Error::State));
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert!(
            matches!(fake.calls.last().unwrap(), Command::Host(host::Request::ReleaseImport { token: original }) if original == &token)
        );
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert_eq!(fake.count("release_import"), 1);
    }
    #[test]
    fn importer_never_adopts_standalone_or_invalid_peer() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.status.role = host::Role::Importer;
        assert_eq!(fake.run(&mut activity, import()), Err(Error::State));
        assert_eq!(fake.count("pair"), 0);
        fake.status.role = host::Role::Idle;
        fake.status.importer = false;
        assert_eq!(fake.run(&mut activity, import()), Err(Error::Unsupported));
        let Request::BeginImport {
            mut peer,
            usb,
            control,
        } = import()
        else {
            unreachable!()
        };
        peer.fingerprint = "0".repeat(64);
        assert!(
            fake.run(&mut activity, Request::BeginImport { peer, usb, control })
                .is_err()
        );
        assert_eq!(fake.count("lease_import"), 0);
    }
    #[test]
    fn ambiguous_creation_and_cancellation_release_without_replay() {
        for op in ["lease_import", "attach", "lease_grant"] {
            for cancel in [false, true] {
                let mut fake = Fake::default();
                let mut activity = Activity::default();
                if cancel {
                    fake.cancel_at = Some(op);
                } else {
                    fake.fail = Some(op);
                }
                let result = if op == "lease_grant" {
                    fake.run(&mut activity, export(&[1]))
                } else {
                    fake.devices = vec![device(1)];
                    fake.run(&mut activity, import())
                        .and_then(|_| fake.run(&mut activity, Request::Poll {}))
                };
                assert!(result.is_err());
                assert_eq!(fake.count(op), 1);
                assert_eq!(
                    fake.count(if op == "lease_grant" {
                        "release_grant"
                    } else {
                        "release_import"
                    }),
                    1
                );
                assert!(activity.state.is_none());
            }
        }
    }
    #[test]
    fn importer_filters_busy_bounds_admission_and_does_not_replay_generations() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, import()).unwrap();
        fake.devices = (1..=10).map(device).collect();
        fake.devices[0].busy = true;
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(fake.count("attach"), MAX_IMPORT_ATTACHMENTS);
        for d in &mut fake.devices {
            d.key.generation += 1;
        }
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(fake.count("attach"), MAX_IMPORT_ATTACHMENTS);
        fake.state = SessionState::Quarantined;
        let snapshot = fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(
            snapshot["sessions"].as_array().unwrap().len(),
            MAX_IMPORT_ATTACHMENTS
        );
        assert_eq!(fake.count("release_import"), 0);
        assert_eq!(
            activity.state.as_ref().unwrap().attempted.len(),
            MAX_IMPORT_ATTACHMENTS
        );
    }
    #[test]
    fn discovery_failure_preserves_existing_attachments() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, import()).unwrap();
        fake.fail = Some("list");
        fake.run(&mut activity, Request::Poll {}).unwrap();
        fake.fail = None;
        fake.clock.set(fake.clock.get() + DISCOVERY_INTERVAL);
        fake.devices = vec![device(1)];
        fake.run(&mut activity, Request::Poll {}).unwrap();
        fake.fail = Some("list");
        fake.clock.set(fake.clock.get() + DISCOVERY_INTERVAL);
        let snapshot = fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(
            snapshot["observation_errors"][0]["error"],
            Error::Unavailable as u16
        );
        assert_eq!(fake.count("release_import"), 0);
    }
    #[test]
    fn one_failed_session_preserves_seven_healthy_sessions() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, import()).unwrap();
        fake.devices = (1..=8).map(device).collect();
        fake.run(&mut activity, Request::Poll {}).unwrap();
        let result = activity
            .execute(
                Request::Poll {},
                2000,
                &mut |command, timeout| {
                    if let Command::Status(id) = command {
                        return Ok(Reply::Session(Session {
                            id,
                            peer: PeerId([0; 32]),
                            devices: vec![],
                            state: if id.serial == 1 {
                                SessionState::Quarantined
                            } else {
                                SessionState::Active
                            },
                            error: (id.serial == 1).then_some(Error::Cleanup),
                        }));
                    }
                    fake.call(command, timeout)
                },
                &|| false,
            )
            .unwrap();
        let snapshot: Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(snapshot["active"], true);
        let state = activity.state.as_ref().unwrap();
        assert_eq!(
            state
                .sessions
                .iter()
                .filter(|s| s.state == SessionState::Active)
                .count(),
            7
        );
        assert_eq!(state.sessions[0].error, Some(Error::Cleanup));
        assert_eq!(fake.count("release_import"), 0);
    }

    #[test]
    fn stale_attach_rejection_does_not_consume_activity_capacity() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, import()).unwrap();
        fake.devices = vec![device(1)];
        activity
            .execute(
                Request::Poll {},
                2000,
                &mut |command, timeout| {
                    if matches!(command, Command::Attach(_)) {
                        return Err(Error::NotFound);
                    }
                    fake.call(command, timeout)
                },
                &|| false,
            )
            .unwrap();
        assert!(activity.state.as_ref().unwrap().attempted.is_empty());
        fake.clock
            .set(activity.state.as_ref().unwrap().discovered.unwrap() + DISCOVERY_INTERVAL);
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(activity.state.as_ref().unwrap().sessions.len(), 1);
        fake.fail = Some("status");
        let snapshot = fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(snapshot["observation_errors"][0]["operation"], "status");
        assert_eq!(activity.state.as_ref().unwrap().sessions.len(), 1);
        assert_eq!(fake.count("release_import"), 0);
    }

    #[test]
    fn discovery_is_throttled_and_stops_at_capacity_without_stopping_renewal() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, import()).unwrap();
        fake.run(&mut activity, Request::Poll {}).unwrap();
        fake.devices = (1..=MAX_IMPORT_ATTACHMENTS as u64).map(device).collect();
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(fake.count("list"), 1);
        assert_eq!(fake.count("attach"), 0);
        fake.clock.set(fake.clock.get() + DISCOVERY_INTERVAL);
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(fake.count("attach"), MAX_IMPORT_ATTACHMENTS);
        let renewals = fake.count("renew_import");
        fake.clock.set(fake.clock.get() + DISCOVERY_INTERVAL);
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert_eq!(fake.count("list"), 2);
        assert!(fake.count("renew_import") > renewals);
    }

    #[test]
    fn slow_eight_device_import_batches_renew_between_operations() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.cost = Duration::from_secs(2);
        fake.run(&mut activity, import()).unwrap();
        fake.devices = (1..=8).map(device).collect();
        fake.run(&mut activity, Request::Poll {}).unwrap();
        let renewals = fake.count("renew_import");
        assert!(renewals > 1);
        fake.run(&mut activity, Request::Poll {}).unwrap();
        assert!(fake.count("renew_import") > renewals + 1);
    }
    #[test]
    fn expired_or_failed_renewals_stop_before_further_device_operations() {
        for expired in [false, true] {
            let mut fake = Fake::default();
            let mut activity = Activity::default();
            fake.run(&mut activity, import()).unwrap();
            fake.clock
                .set(fake.clock.get() + Duration::from_secs(if expired { 13 } else { 3 }));
            fake.fail = Some("renew_import");
            assert_eq!(
                fake.run(&mut activity, Request::Poll {}),
                Err(if expired {
                    Error::Deadline
                } else {
                    Error::Unavailable
                })
            );
            assert_eq!(fake.count("list"), 0);
            assert_eq!(fake.count("renew_import"), usize::from(!expired));
            assert_eq!(fake.count("release_import"), 1);
        }
    }
    #[test]
    fn exporter_owns_only_selected_grants_and_reuses_idle_exports() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        for _ in 0..2 {
            fake.run(&mut activity, export(&[1])).unwrap();
            fake.clock.set(fake.clock.get() + Duration::from_secs(3));
            fake.run(&mut activity, Request::Poll {}).unwrap();
            fake.run(&mut activity, Request::Stop {}).unwrap();
        }
        assert_eq!(fake.count("export"), 1);
        assert_eq!(fake.count("lease_grant"), 2);
        assert_eq!(fake.count("renew_grant"), 2);
        assert_eq!(fake.count("release_grant"), 2);
        let grants: Vec<_> = fake
            .calls
            .iter()
            .filter_map(|c| {
                if let Command::LeaseGrant { token, .. } = c {
                    Some(token)
                } else {
                    None
                }
            })
            .collect();
        assert_ne!(grants[0], grants[1]);
    }
    #[test]
    fn explicit_idle_cleanup_allows_role_switch_without_revoking_enrollment() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, export(&[1])).unwrap();
        assert_eq!(
            fake.run(&mut activity, Request::ClearIdle {}),
            Err(Error::State)
        );
        assert_eq!(fake.count("clear"), 0);
        assert!(activity.state.is_some());
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert_eq!(fake.count("clear"), 0); // Stop keeps prepared devices reusable.
        assert!(!fake.devices.is_empty());
        // Another application's grant prevents even deliberate cleanup.
        fake.leases
            .insert(DeviceId(2), fake.clock.get() + Duration::from_secs(15));
        assert_eq!(
            fake.run(&mut activity, Request::ClearIdle {}),
            Err(Error::State)
        );
        assert!(!fake.devices.is_empty());
        fake.leases.clear();
        fake.fail = Some("clear");
        assert_eq!(
            fake.run(&mut activity, Request::ClearIdle {}),
            Err(Error::Unavailable)
        );
        assert!(!fake.devices.is_empty());
        fake.fail = None;
        fake.run(&mut activity, Request::ClearIdle {}).unwrap();
        assert!(fake.devices.is_empty());
        fake.run(&mut activity, import()).unwrap();
        assert_eq!(fake.count("lease_import"), 1);
        assert_eq!(fake.count("pair"), 2);
    }

    #[test]
    fn exporter_rejects_storage_wrong_model_missing_or_shared_devices() {
        for scenario in [
            "storage",
            "missing",
            "model",
            "shared",
            "busy",
            "old",
            "privilege",
            "unsupported",
            "importer",
        ] {
            let mut fake = Fake::default();
            let mut activity = Activity::default();
            match scenario {
                "storage" => fake.storage = true,
                "missing" => fake.physical.clear(),
                "model" => fake.physical[0].product += 1,
                "shared" => {
                    let mut d = device(1);
                    d.shared = true;
                    fake.devices.push(d);
                }
                "busy" => {
                    let mut d = device(1);
                    d.busy = true;
                    fake.devices.push(d);
                }
                "old" => fake.status.grant_leases = false,
                "privilege" => fake.status.capture_ready = false,
                "unsupported" => fake.status.exporter = false,
                "importer" => fake.status.role = host::Role::Importer,
                _ => unreachable!(),
            }
            assert!(fake.run(&mut activity, export(&[1])).is_err(), "{scenario}");
            assert_eq!(fake.count("lease_grant"), 0, "{scenario}");
        }
    }
    #[test]
    fn exporter_preflights_all_devices_and_attempts_every_release() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        assert_eq!(
            fake.run(&mut activity, export(&[1, 2])),
            Err(Error::NotFound)
        );
        assert_eq!(fake.count("release_grant"), 0);
        assert_eq!(fake.count("pair"), 0);
        assert_eq!(fake.count("export"), 0);
        fake.physical.push(physical(2));
        fake.run(&mut activity, export(&[1, 2])).unwrap();
        fake.fail = Some("release_grant");
        assert_eq!(
            fake.run(&mut activity, Request::Stop {}),
            Err(Error::Unavailable)
        );
        assert_eq!(fake.count("release_grant"), 2);
        let token = activity.state.as_ref().unwrap().token;
        assert!(activity.state.as_ref().unwrap().stopping);
        fake.fail = None;
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert!(activity.state.is_none());
        assert!(fake.calls.iter().rev().take(2).all(|call| matches!(call, Command::ReleaseGrant { token: original, .. } if *original == token)));
    }
    #[test]
    fn unplugged_export_grants_do_not_strand_activity_cleanup_or_reuse() {
        for poll in [false, true] {
            let mut fake = Fake::default();
            let mut activity = Activity::default();
            fake.run(&mut activity, export(&[1])).unwrap();
            // Removal invalidates that generation and its grant; release and
            // renewal now return the real engine's definitive NotFound result.
            fake.absent_grants = true;
            fake.leases.clear();
            fake.devices.clear();
            if poll {
                fake.clock.set(fake.clock.get() + Duration::from_secs(3));
                assert_eq!(
                    fake.run(&mut activity, Request::Poll {}),
                    Err(Error::NotFound)
                );
            } else {
                fake.run(&mut activity, Request::Stop {}).unwrap();
            }
            assert!(activity.state.is_none());
            assert_eq!(fake.count("release_grant"), 1);
            fake.run(&mut activity, Request::Stop {}).unwrap();
            assert_eq!(fake.count("release_grant"), 1);
            fake.run(&mut activity, Request::ClearIdle {}).unwrap();
            fake.absent_grants = false;
            fake.run(&mut activity, export(&[1])).unwrap();
            assert!(activity.state.is_some());
        }
    }

    #[test]
    fn exporter_checks_expiry_instead_of_resurrecting_grants() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        fake.run(&mut activity, export(&[1])).unwrap();
        fake.clock.set(fake.clock.get() + Duration::from_secs(15));
        assert_eq!(
            fake.run(&mut activity, Request::Poll {}),
            Err(Error::Deadline)
        );
        assert_eq!(fake.count("renew_grant"), 0);
        assert_eq!(fake.count("release_grant"), 1);
    }
    #[test]
    fn validation_and_cancellation_precede_mutations() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        for ids in [vec![], vec![1, 1], (1..=9).collect()] {
            assert_eq!(fake.run(&mut activity, export(&ids)), Err(Error::Invalid));
        }
        fake.cancelled.set(true);
        assert_eq!(fake.run(&mut activity, import()), Err(Error::Cancelled));
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn runtime_capture_generation_is_distinct_from_the_os_incarnation() {
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        let mut old = device(1);
        old.key.generation = 2;
        fake.devices.push(old);
        fake.endpoints = Some(("0.0.0.0:3337".into(), "0.0.0.0:3338".into()));
        fake.run(&mut activity, export(&[1])).unwrap();
        assert_eq!(fake.count("lease_grant"), 1);
    }

    #[test]
    fn replug_between_export_and_grant_never_shares_the_replacement() {
        let mut fake = Fake {
            replug: true,
            ..Fake::default()
        };
        let mut activity = Activity::default();
        assert_eq!(fake.run(&mut activity, export(&[1])), Err(Error::NotFound));
        assert_eq!(fake.count("export"), 1);
        assert_eq!(fake.count("lease_grant"), 0);
    }

    #[test]
    fn slow_export_setup_renews_earlier_grants() {
        let mut fake = Fake {
            cost: Duration::from_secs(2),
            physical: vec![physical(1), physical(2)],
            ..Fake::default()
        };
        let mut activity = Activity::default();
        fake.run(&mut activity, export(&[1, 2])).unwrap();
        assert!(fake.count("renew_grant") > 0);
        assert_eq!(fake.count("lease_grant"), 2);
        fake.cost = Duration::ZERO;
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert_eq!(fake.count("release_grant"), 2);
    }
    #[test]
    fn cleanup_deadline_retains_only_unacknowledged_tokens() {
        let mut fake = Fake {
            physical: vec![physical(1), physical(2)],
            ..Fake::default()
        };
        let mut activity = Activity::default();
        fake.run(&mut activity, export(&[1, 2])).unwrap();
        let token = activity.state.as_ref().unwrap().token;
        fake.cost = Duration::from_secs(2);
        assert_eq!(
            fake.run(&mut activity, Request::Stop {}),
            Err(Error::Deadline)
        );
        assert_eq!(fake.count("release_grant"), 1);
        let state = activity.state.as_ref().unwrap();
        assert_eq!(state.token, token);
        assert_eq!(state.grants.len(), 1);
        assert!(state.stopping);
        assert_eq!(fake.run(&mut activity, Request::Poll {}), Err(Error::State));
        assert_eq!(fake.count("release_grant"), 1);
        fake.cost = Duration::ZERO;
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert!(activity.state.is_none());
        assert_eq!(fake.count("release_grant"), 2);
    }

    #[test]
    fn maximum_export_rejects_unsafe_budgets_before_mutation() {
        let ids: Vec<_> = (1..=MAX_IMPORT_ATTACHMENTS as u64).collect();
        let mut fake = Fake::default();
        let mut activity = Activity::default();
        assert_eq!(fake.run(&mut activity, export(&ids)), Err(Error::Invalid));
        assert!(fake.calls.is_empty());
        assert!(activity.state.is_none());
    }

    #[test]
    fn slow_maximum_export_setup_and_poll_keep_every_grant_alive() {
        const CALL_MS: u64 = 1_000;
        const POLLS: usize = 4;
        let ids: Vec<_> = (1..=MAX_IMPORT_ATTACHMENTS as u64).collect();
        let mut fake = Fake {
            cost: Duration::from_millis(CALL_MS),
            physical: ids.iter().copied().map(physical).collect(),
            check_expiry: true,
            ..Fake::default()
        };
        let mut activity = Activity::default();
        fake.run_with_timeout(&mut activity, export(&ids), CALL_MS)
            .unwrap();
        assert_eq!(fake.count("lease_grant"), MAX_IMPORT_ATTACHMENTS);
        for _ in 0..POLLS {
            fake.clock
                .set(fake.clock.get() + Duration::from_millis(RENEW_INTERVAL_MS));
            fake.run_with_timeout(&mut activity, Request::Poll {}, CALL_MS)
                .unwrap();
        }
        assert_eq!(fake.leases.len(), MAX_IMPORT_ATTACHMENTS);
        // A later caller cannot increase the budget beyond what the group supports.
        assert_eq!(
            fake.run(&mut activity, Request::Poll {}),
            Err(Error::Invalid)
        );
        assert!(activity.state.as_ref().unwrap().stopping);
        fake.cost = Duration::ZERO;
        fake.run(&mut activity, Request::Stop {}).unwrap();
        assert!(activity.state.is_none());
    }

    #[test]
    fn prepared_export_rejects_changed_listener_addresses() {
        for change_usb in [false, true] {
            let mut fake = Fake::default();
            let mut activity = Activity::default();
            fake.run(&mut activity, export(&[1])).unwrap();
            fake.run(&mut activity, Request::Stop {}).unwrap();
            let mut request = export(&[1]);
            let Request::BeginExport { usb, control, .. } = &mut request else {
                unreachable!()
            };
            if change_usb {
                *usb = "127.0.0.1:3337".into();
            } else {
                *control = "127.0.0.1:3338".into();
            }
            assert_eq!(fake.run(&mut activity, request), Err(Error::State));
            assert_eq!(fake.count("check_export"), 1);
            assert_eq!(fake.count("export"), 1);
            assert_eq!(fake.count("lease_grant"), 1);
        }
    }
}
