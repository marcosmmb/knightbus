//! Application sessions. The client supplies authenticated peer data and user
//! selections, while the SDK resolves the host once and manages its identity.
use super::*;
use knightbus_platform::application as native;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

/// Managed application contract version.
pub const VERSION: u32 = 1;
// Eight grants plus a spare operation must fit within one lease.
const EXPORT_TIMEOUT_MS: u64 = 1000;
const IMPORT_TIMEOUT_MS: u64 = 2000;

/// Purpose of the connection, fixed for its lifetime.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Role {
    /// Read-only local USB device discovery.
    Inventory = 0,
    /// Share explicitly selected local devices.
    Export = 1,
    /// Attach devices from an authenticated peer.
    Import = 2,
}
/// Host preference. An explicit choice is never silently changed.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Mode {
    /// Choose using native permissions before opening a host.
    Automatic = 0,
    /// Use an application-owned in-process host.
    Embedded = 1,
    /// Use the OS-authenticated local helper.
    Service = 2,
}

/// Select a single host and resolve its private state directory or endpoint.
pub fn resolve(
    role: Role,
    mode: Mode,
    profile: &Path,
    endpoint: Option<&Path>,
) -> Result<(Mode, PathBuf)> {
    let service = match mode {
        Mode::Automatic => {
            role != Role::Inventory
                && native::needs_service(role == Role::Import, crate::ipc::process::privileged()?)?
        }
        Mode::Embedded => false,
        Mode::Service => true,
    };
    if service {
        let path = match endpoint {
            Some(p) if p.is_absolute() => p.to_owned(),
            Some(_) => return Err(Error::Invalid),
            None => crate::service_endpoint()?,
        };
        return Ok((Mode::Service, path));
    }
    let base = native::profile(profile)?;
    std::fs::create_dir_all(&base).map_err(|_| Error::Denied)?;
    Ok((Mode::Embedded, base.join("KnightBus")))
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Devices {},
    Inspect {
        registry: String,
    },
    InspectStorage {
        registry: String,
    },
    Prepare {
        devices: Vec<Selection>,
        storage_registry: Option<String>,
    },
    Begin {
        peer: Identity,
        address: IpAddr,
        usb: u16,
        control: u16,
    },
    Poll {},
}

/// Successful display inspections are short lived. Explicit selection and
/// export preparation always inspect the current device without this cache.
const INSPECTION_TTL: Duration = Duration::from_secs(30);

/// A physical device and its eligibility for the application picker.
pub struct InventoryItem {
    /// Device information for presentation and selection.
    pub device: host::Physical,
    /// False for storage and devices that cannot currently be inspected.
    pub selectable: bool,
}

fn storage_plan(registry: &str) -> Result<platform::StoragePlan> {
    knightbus_platform::exporter()
        .ok_or(Error::Unsupported)?
        .storage_plan(crate::config::number(registry)?)
}

fn is_storage(
    registry: String,
    call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
) -> Result<bool> {
    let Reply::Inspection(device) = call(
        Command::Host(host::Request::Inspect { registry }),
        MAX_TIMEOUT_MS,
    )?
    else {
        return Err(Error::Invalid);
    };
    Ok(device.is_storage())
}

fn devices(call: &mut dyn FnMut(Command, u64) -> Result<Reply>) -> Result<Vec<host::Physical>> {
    let Reply::Host(host::Reply::Physical(devices)) =
        call(Command::Host(host::Request::Physical), MAX_TIMEOUT_MS)?
    else {
        return Err(Error::Invalid);
    };
    Ok(devices)
}

/// Redacted transition delivered to the application owning an importer.
#[derive(Debug, PartialEq, Eq)]
pub enum DeviceEvent {
    /// One new device is active.
    Attached,
    /// A session or observation reported a stable SDK error code.
    Failed(u16),
}

/// Per-handle selection, consumed once by begin. Close releases the underlying activity.
pub struct Application {
    role: Role,
    direct: bool,
    selected: Option<Vec<Selection>>,
    inspections: BTreeMap<(String, String), (Instant, bool)>,
    previous: Vec<(SessionId, SessionState, Option<Error>)>,
    observations: Vec<Value>,
}

impl Application {
    /// Bind a session to the host chosen by resolve.
    pub fn new(role: Role, direct: bool) -> Self {
        Self {
            role,
            direct,
            selected: None,
            inspections: BTreeMap::new(),
            previous: vec![],
            observations: vec![],
        }
    }

    /// Refresh the picker without granting permission or making a claim.
    pub fn inventory(
        &mut self,
        call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
    ) -> Result<Vec<InventoryItem>> {
        if self.role != Role::Inventory {
            return Err(Error::State);
        }
        let previous = std::mem::take(&mut self.inspections);
        let mut next = BTreeMap::new();
        let mut items = Vec::new();
        for device in devices(call)? {
            let key = (device.id.clone(), device.registry.clone());
            let inspection = previous
                .get(&key)
                .copied()
                .filter(|(at, _)| at.elapsed() < INSPECTION_TTL);
            let selectable = if let Some(entry) = inspection {
                next.insert(key, entry);
                entry.1
            } else {
                match is_storage(device.registry.clone(), call) {
                    Ok(storage) => {
                        let value = !storage;
                        next.insert(key, (Instant::now(), value));
                        value
                    }
                    Err(Error::State | Error::Denied | Error::Unsupported | Error::NotFound) => {
                        false
                    }
                    Err(e) => return Err(e),
                }
            };
            items.push(InventoryItem { device, selectable });
        }
        self.inspections = next;
        Ok(items)
    }

    /// Maintain leases and report each newly attached device or changed error.
    /// Session identifiers are only used internally for change detection.
    pub fn poll(
        &mut self,
        activity: &mut Activity,
        call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<DeviceEvent>> {
        let timeout = match self.role {
            Role::Inventory => return Err(Error::State),
            Role::Import => IMPORT_TIMEOUT_MS,
            Role::Export => EXPORT_TIMEOUT_MS,
        };
        activity.execute(Request::Poll {}, timeout, call, cancelled)?;
        let state = activity.state.as_ref().ok_or(Error::State)?;
        let mut changes = Vec::new();
        let mut current = Vec::new();
        for session in &state.sessions {
            let item = (session.id, session.state, session.error);
            if !self.previous.contains(&item) {
                if let Some(error) = session.error {
                    changes.push(DeviceEvent::Failed(error as u16));
                } else if session.state == SessionState::Active {
                    changes.push(DeviceEvent::Attached);
                }
            }
            current.push(item);
        }
        self.previous = current;
        for error in &state.observation_errors {
            if !self.observations.contains(error) {
                changes.push(DeviceEvent::Failed(
                    error["error"]
                        .as_u64()
                        .and_then(|e| u16::try_from(e).ok())
                        .ok_or(Error::Internal)?,
                ));
            }
        }
        self.observations.clone_from(&state.observation_errors);
        Ok(changes)
    }

    /// Execute one bounded operation. Cancellation never suppresses cleanup.
    pub fn execute(
        &mut self,
        activity: &mut Activity,
        input: &[u8],
        call: &mut dyn FnMut(Command, u64) -> Result<Reply>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>> {
        if input.len() > crate::json::MAX_BYTES {
            return Err(Error::Invalid);
        }
        let op: Operation = serde_json::from_slice(input).map_err(|_| Error::Invalid)?;
        let timeout = match self.role {
            Role::Export => EXPORT_TIMEOUT_MS,
            Role::Import => IMPORT_TIMEOUT_MS,
            Role::Inventory => MAX_TIMEOUT_MS,
        };
        let mut ctx = Context {
            call,
            cancelled,
            timeout,
            now: &Instant::now,
        };
        let value = match op {
            Operation::Devices {} if self.role == Role::Inventory => {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                json!(devices(call)?)
            }
            Operation::Inspect { registry } if self.role == Role::Inventory => {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                self.inspections.retain(|(_, id), _| *id != registry);
                json!(!is_storage(registry, call)?)
            }
            Operation::InspectStorage { registry } if self.role == Role::Inventory => {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                json!(is_storage(registry.clone(), call)? && storage_plan(&registry).is_ok())
            }
            Operation::Prepare {
                devices,
                storage_registry,
            } if self.role == Role::Export && activity.state.is_none() => {
                self.selected = None;
                activity.prepared = None;
                let checked = preflight(Some(&devices), storage_registry.as_deref(), &mut ctx)?;
                let storage = storage_registry
                    .map(|registry| storage_plan(&registry).map(|plan| (registry, plan)))
                    .transpose()?;
                if self.direct {
                    for device in &checked.physical {
                        if cancelled() {
                            return Err(Error::Cancelled);
                        }
                        native::authorize_capture(&device.registry)?;
                    }
                }
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                activity.prepared = Some(Prepared {
                    inspected: checked.inspected,
                    storage,
                });
                self.selected = Some(devices);
                json!(checked.identity)
            }
            Operation::Begin {
                peer,
                address,
                usb,
                control,
            } => {
                let usb = SocketAddr::new(address, usb).to_string();
                let control = SocketAddr::new(address, control).to_string();
                let request = match self.role {
                    Role::Inventory => return Err(Error::State),
                    Role::Import => Request::BeginImport { peer, usb, control },
                    Role::Export => Request::BeginExport {
                        peer,
                        usb,
                        control,
                        devices: self.selected.take().ok_or(Error::State)?,
                    },
                };
                let bytes = activity.execute(request, timeout, call, cancelled)?;
                let mut result: Value =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Internal)?;
                result["identity"].take()
            }
            Operation::Poll {} if self.role != Role::Inventory => {
                let bytes = activity.execute(Request::Poll {}, timeout, call, cancelled)?;
                let snapshot: Value =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Internal)?;
                let sessions = snapshot["sessions"].as_array().ok_or(Error::Internal)?;
                let mut status = sessions
                    .iter()
                    .map(|s| json!({"state":s["state"],"error":s["error"]}))
                    .collect::<Vec<_>>();
                for e in snapshot["observation_errors"]
                    .as_array()
                    .ok_or(Error::Internal)?
                {
                    status.push(json!({"state":e["operation"],"error":e["error"]}));
                }
                Value::Array(status)
            }
            _ => return Err(Error::State),
        };
        let result = serde_json::to_vec(&value).map_err(|_| Error::Internal)?;
        if result.len() > crate::json::MAX_BYTES {
            return Err(Error::Exhausted);
        }
        Ok(result)
    }
}
