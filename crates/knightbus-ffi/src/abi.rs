//! Panic-contained C ABI over the shared SDK. All allocated objects have an
//! explicit release function. See include/knightbus.h for ownership and threading.
use knightbus_sdk::{
    Client, Embedded, Runtime,
    activity::application::{self, Application, Mode as Preference, Role},
    config::{Configuration, MAX_CONFIG_BYTES},
    core::*,
    ipc,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

/// C ABI version, independent of the USB/IP version.
pub const ABI_VERSION: u32 = 1;
// Bound foreign path inputs before constructing an owned OS path.
const MAX_ENDPOINT_PATH_BYTES: usize = 4096;
/// Opaque, single-thread-at-a-time control connection.
pub struct KbHandle {
    mode: Mode,
    next: u64,
    poisoned: bool,
    activity: knightbus_sdk::activity::Activity,
    application: Option<Application>,
}
enum Mode {
    Embedded { control: Embedded, runtime: Runtime },
    Service(Client),
    Host(knightbus_sdk::service::EmbeddedHost),
}
impl Mode {
    fn activity_request(&mut self, command: Command, timeout: u64) -> Result<Reply> {
        match self {
            Mode::Host(host) => host.request(command, timeout),
            Mode::Embedded { control, .. } => control.request(command, timeout),
            Mode::Service(control) => {
                if matches!(
                    command,
                    Command::ReleaseGrant { .. }
                        | Command::Host(host::Request::ReleaseImport { .. })
                ) {
                    control.release_activity(command, timeout)
                } else {
                    control.request(command, timeout)
                }
            }
        }
    }
}
/// Opaque immutable response allocation; valid until kb_buffer_free.
pub struct KbBuffer(Vec<u8>);
fn guard(run: impl FnOnce() -> Result<()>) -> u16 {
    catch_unwind(AssertUnwindSafe(run))
        .unwrap_or(Err(Error::Internal))
        .map_or_else(|e| e as u16, |()| 0)
}
unsafe fn bytes<'a>(data: *const u8, len: usize, max: usize) -> Result<&'a [u8]> {
    if data.is_null() || len == 0 || len > max {
        return Err(Error::Invalid);
    }
    // SAFETY: the caller supplies a readable allocation of len bytes.
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}
/// Return the immutable, NUL-terminated product build version. Do not free.
#[unsafe(no_mangle)]
pub extern "C" fn kb_version() -> *const std::ffi::c_char {
    VERSION_C.as_ptr()
}
/// Return the ABI version without creating any host or connection.
#[unsafe(no_mangle)]
pub extern "C" fn kb_abi_version() -> u32 {
    ABI_VERSION
}
/// Return the management schema version used by request/response frames.
#[unsafe(no_mangle)]
pub extern "C" fn kb_control_version() -> u16 {
    CONTROL_VERSION
}
/// Start an embedded native host using bounded UTF-8 configuration bytes.
/// # Safety
/// `config` must be readable for `len` bytes; `out` must be writable and aligned.
/// Serialize calls on the resulting handle and release it exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_embedded_open(
    version: u32,
    config: *const u8,
    len: usize,
    out: *mut *mut KbHandle,
) -> u16 {
    guard(|| {
        if out.is_null() {
            return Err(Error::Invalid);
        }
        // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
        unsafe {
            *out = std::ptr::null_mut();
        }
        if version != ABI_VERSION {
            return Err(Error::Version);
        }
        // SAFETY: The caller guarantees the input range; bytes also checks null and length bounds.
        let text = std::str::from_utf8(unsafe { bytes(config, len, MAX_CONFIG_BYTES)? })
            .map_err(|_| Error::Invalid)?;
        let runtime = Runtime::start(&Configuration::parse(text)?)?;
        let control = Embedded::connect(&runtime)?;
        let handle = KbHandle {
            mode: Mode::Embedded { control, runtime },
            next: 0,
            poisoned: false,
            activity: Default::default(),
            application: None,
        };
        // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
        unsafe {
            *out = Box::into_raw(Box::new(handle));
        }
        Ok(())
    })
}
/// Open an OS-authenticated Service connection without owning the daemon.
/// # Safety
/// `path` must be readable for `len` UTF-8 bytes and `out` writable and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_service_open(
    version: u32,
    path: *const u8,
    len: usize,
    out: *mut *mut KbHandle,
) -> u16 {
    // SAFETY: Forward the caller's input and output guarantees.
    unsafe {
        open_path(version, path, len, out, |path| {
            Ok((Mode::Service(knightbus_sdk::connect_local(path)?), None))
        })
    }
}

/// Start an idle in-process host for control and activity requests.
/// # Safety
/// `path` must be readable for `len` UTF-8 bytes and `out` writable and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_embedded_host_open(
    version: u32,
    path: *const u8,
    len: usize,
    out: *mut *mut KbHandle,
) -> u16 {
    // SAFETY: Forward the caller's input and output guarantees.
    unsafe {
        open_path(version, path, len, out, |path| {
            Ok((
                Mode::Host(knightbus_sdk::service::EmbeddedHost::open(path)?),
                None,
            ))
        })
    }
}

unsafe fn open_path(
    version: u32,
    path: *const u8,
    len: usize,
    out: *mut *mut KbHandle,
    open: impl FnOnce(&Path) -> Result<(Mode, Option<Application>)>,
) -> u16 {
    guard(|| {
        if out.is_null() {
            return Err(Error::Invalid);
        }
        // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
        unsafe {
            *out = std::ptr::null_mut();
        }
        if version != ABI_VERSION {
            return Err(Error::Version);
        }
        // SAFETY: The caller guarantees the input range; bytes also checks null and length bounds.
        let path = std::str::from_utf8(unsafe { bytes(path, len, MAX_ENDPOINT_PATH_BYTES)? })
            .map_err(|_| Error::Invalid)?;
        let (mode, application) = open(Path::new(path))?;
        let handle = KbHandle {
            mode,
            application,
            next: 0,
            poisoned: false,
            activity: Default::default(),
        };
        // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
        unsafe {
            *out = Box::into_raw(Box::new(handle));
        }
        Ok(())
    })
}
/// Open a managed application session. An empty endpoint selects the native default.
/// # Safety
/// Both input ranges must be readable for the specified lengths and out writable.
/// Close the returned handle once after serializing all calls on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_application_open(
    version: u32,
    role: u32,
    preference: u32,
    profile: *const u8,
    len: usize,
    endpoint: *const u8,
    endpoint_len: usize,
    out: *mut *mut KbHandle,
) -> u16 {
    // SAFETY: open_path validates and borrows the caller-provided profile and output.
    unsafe {
        open_path(version, profile, len, out, |profile| {
            let role = match role {
                v if v == Role::Inventory as u32 => Role::Inventory,
                v if v == Role::Export as u32 => Role::Export,
                v if v == Role::Import as u32 => Role::Import,
                _ => return Err(Error::Invalid),
            };
            let preference = match preference {
                v if v == Preference::Automatic as u32 => Preference::Automatic,
                v if v == Preference::Embedded as u32 => Preference::Embedded,
                v if v == Preference::Service as u32 => Preference::Service,
                _ => return Err(Error::Invalid),
            };
            let endpoint = if endpoint_len == 0 {
                None
            } else {
                let input = bytes(endpoint, endpoint_len, MAX_ENDPOINT_PATH_BYTES)?;
                Some(Path::new(
                    std::str::from_utf8(input).map_err(|_| Error::Invalid)?,
                ))
            };
            let (preference, path) = application::resolve(role, preference, profile, endpoint)?;
            let mode = match preference {
                Preference::Service => Mode::Service(knightbus_sdk::connect_local(&path)?),
                Preference::Embedded => {
                    Mode::Host(knightbus_sdk::service::EmbeddedHost::open(&path)?)
                }
                Preference::Automatic => return Err(Error::Internal),
            };
            Ok((
                mode,
                Some(Application::new(role, preference == Preference::Embedded)),
            ))
        })
    }
}
/// Execute one bounded management frame. IDs strictly increase on each handle.
/// `timeout_ms` replaces the frame's deadline with a negotiated host-clock deadline.
/// A zero return means a response exists; operation errors are encoded in that response.
/// # Safety
/// Handle must be live and exclusively borrowed; frame readable for len bytes;
/// out writable. Response must be released once with kb_buffer_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_call(
    handle: *mut KbHandle,
    frame: *const u8,
    len: usize,
    timeout_ms: u64,
    out: *mut *mut KbBuffer,
) -> u16 {
    if out.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
    unsafe {
        *out = std::ptr::null_mut();
    }
    if handle.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: The ABI caller guarantees a live, aligned object and exclusive access where required.
    let handle = unsafe { &mut *handle };
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        if handle.poisoned || handle.application.is_some() {
            return Err(Error::State);
        }
        // SAFETY: The caller guarantees the input range; bytes also checks null and length bounds.
        let request = ipc::decode_request(unsafe { bytes(frame, len, ipc::MAX_FRAME)? })?;
        if request.version != CONTROL_VERSION {
            return Err(Error::Version);
        }
        if request.id <= handle.next {
            return Err(Error::Invalid);
        }
        handle.next = request.id;
        let result = match &mut handle.mode {
            Mode::Embedded { control, .. } => control.request(request.command, timeout_ms),
            Mode::Service(control) => control.request(request.command, timeout_ms),
            Mode::Host(host) => host.request(request.command, timeout_ms),
        };
        let response = Response {
            id: request.id,
            result,
        };
        let bytes = ipc::encode_response(&response).or_else(|e| {
            ipc::encode_response(&Response {
                id: request.id,
                result: Err(e),
            })
        })?;
        // SAFETY: The caller supplies aligned writable output storage; null was rejected above.
        unsafe {
            *out = Box::into_raw(Box::new(KbBuffer(bytes)));
        }
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e as u16,
        Err(_) => {
            handle.poisoned = true;
            Error::Internal as u16
        }
    }
}
/// JSON codec version; not the daemon control version.
#[unsafe(no_mangle)]
pub extern "C" fn kb_json_version() -> u32 {
    knightbus_sdk::json::VERSION
}
/// Execute a JSON command over either host adapter. A successful response is an
/// owned UTF-8 JSON buffer. Errors return the same stable numeric codes as kb_call.
/// # Safety
/// Same exclusive handle and buffer ownership rules as kb_call. Input must be
/// readable for len bytes; out must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_call_json(
    handle: *mut KbHandle,
    version: u32,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    out: *mut *mut KbBuffer,
) -> u16 {
    if out.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: The caller supplies writable aligned output storage.
    unsafe {
        *out = std::ptr::null_mut();
    }
    if handle.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: The caller guarantees a live exclusively borrowed handle.
    let handle = unsafe { &mut *handle };
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        if handle.poisoned || handle.application.is_some() {
            return Err(Error::State);
        }
        if version != knightbus_sdk::json::VERSION {
            return Err(Error::Version);
        }
        // SAFETY: The caller guarantees the readable input range.
        let command = knightbus_sdk::json::command(unsafe {
            bytes(data, len, knightbus_sdk::json::MAX_BYTES)?
        })?;
        let reply = match &mut handle.mode {
            Mode::Embedded { control, .. } => control.request(command, timeout_ms),
            Mode::Service(control) => control.request(command, timeout_ms),
            Mode::Host(host) => host.request(command, timeout_ms),
        }?;
        let bytes = knightbus_sdk::json::reply(reply)?;
        // SAFETY: The caller supplies writable aligned output storage.
        unsafe {
            *out = Box::into_raw(Box::new(KbBuffer(bytes)));
        }
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e as u16,
        Err(_) => {
            handle.poisoned = true;
            Error::Internal as u16
        }
    }
}
/// Version of the optional application-activity facade.
#[unsafe(no_mangle)]
pub extern "C" fn kb_activity_version() -> u32 {
    knightbus_sdk::activity::VERSION
}
/// Validate a public identity without opening a service or granting access.
/// # Safety
/// Input must be readable for len bytes. No pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_identity_validate(data: *const u8, len: usize) -> u16 {
    guard(|| {
        // SAFETY: The caller guarantees the readable input range.
        knightbus_sdk::activity::validate_identity(unsafe {
            bytes(data, len, knightbus_sdk::json::MAX_BYTES)?
        })
    })
}
/// Synchronous cancellation probe; nonzero cancels between management calls.
/// The callback must not throw, unwind or reenter this handle.
pub type KbCancelled = Option<unsafe extern "C" fn(*mut std::ffi::c_void) -> u8>;
/// Execute an application-owned activity using the same local control handle.
/// Failures release only this activity. Stop is explicit; close also attempts
/// release. Expiring daemon leases remain the crash/failed-cleanup fallback.
/// # Safety
/// Same pointer/serialization contract as kb_call_json. The cancellation context
/// must remain live for this call; the callback is synchronous and never retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_activity_json(
    handle: *mut KbHandle,
    version: u32,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    cancelled: KbCancelled,
    context: *mut std::ffi::c_void,
    out: *mut *mut KbBuffer,
) -> u16 {
    // SAFETY: Forward the caller's buffer and exclusive handle guarantees.
    unsafe {
        run_activity(
            handle,
            version,
            data,
            len,
            Some(timeout_ms),
            cancelled,
            context,
            out,
        )
    }
}

/// Execute a managed request using the role's lease and deadline policy.
/// # Safety
/// Same exclusive handle, callback and allocation contract as kb_activity_json.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_application_json(
    handle: *mut KbHandle,
    version: u32,
    data: *const u8,
    len: usize,
    cancelled: KbCancelled,
    context: *mut std::ffi::c_void,
    out: *mut *mut KbBuffer,
) -> u16 {
    // SAFETY: Forward the caller's buffer and exclusive handle guarantees.
    unsafe { run_activity(handle, version, data, len, None, cancelled, context, out) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn run_activity(
    handle: *mut KbHandle,
    version: u32,
    data: *const u8,
    len: usize,
    timeout: Option<u64>,
    cancelled: KbCancelled,
    context: *mut std::ffi::c_void,
    out: *mut *mut KbBuffer,
) -> u16 {
    if out.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: Caller provides aligned writable output storage.
    unsafe {
        *out = std::ptr::null_mut();
    }
    if handle.is_null() {
        return Error::Invalid as u16;
    }
    // SAFETY: Caller exclusively owns this live handle for the call.
    let handle = unsafe { &mut *handle };
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        if handle.poisoned {
            return Err(Error::State);
        }
        let expected = if timeout.is_some() {
            knightbus_sdk::activity::VERSION
        } else {
            application::VERSION
        };
        if version != expected {
            return Err(Error::Version);
        }
        // SAFETY: Caller guarantees the input allocation.
        let input = unsafe { bytes(data, len, knightbus_sdk::json::MAX_BYTES)? };
        let probe = || {
            cancelled.is_some_and(|probe| {
                // SAFETY: Caller guarantees the callback/context lifetime and no unwind.
                unsafe { probe(context) != 0 }
            })
        };
        let mode = &mut handle.mode;
        let mut call = |command, timeout| mode.activity_request(command, timeout);
        let bytes = match (timeout, &mut handle.application) {
            (Some(timeout), None) => handle.activity.execute(
                knightbus_sdk::activity::request(input)?,
                timeout,
                &mut call,
                &probe,
            )?,
            (None, Some(app)) => app.execute(&mut handle.activity, input, &mut call, &probe)?,
            _ => return Err(Error::State),
        };
        // SAFETY: Caller provides aligned writable output storage.
        unsafe {
            *out = Box::into_raw(Box::new(KbBuffer(bytes)));
        }
        Ok(())
    }));
    match result {
        Ok(result) => result.map_or_else(|e| e as u16, |()| 0),
        Err(_) => {
            handle.poisoned = true;
            Error::Internal as u16
        }
    }
}
/// Borrow one inspected device and its UTF-8 display name during enumeration.
pub type KbDeviceVisitor =
    unsafe extern "C" fn(*mut std::ffi::c_void, u64, u64, u16, u16, *const u8, usize, u8) -> u8;
/// Report one attachment or device diagnostic without exposing identity data.
pub type KbDeviceEvent = unsafe extern "C" fn(*mut std::ffi::c_void, u16);

fn managed(
    handle: &mut KbHandle,
    run: impl FnOnce(&mut Application, &mut Mode, &mut knightbus_sdk::activity::Activity) -> Result<()>,
) -> u16 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.poisoned {
            return Err(Error::State);
        }
        let app = handle.application.as_mut().ok_or(Error::State)?;
        run(app, &mut handle.mode, &mut handle.activity)
    }));
    match result {
        Ok(result) => result.map_or_else(|e| e as u16, |()| 0),
        Err(_) => {
            handle.poisoned = true;
            Error::Internal as u16
        }
    }
}

/// Enumerate inspected devices without claiming any of them.
/// # Safety
/// Exclusively borrow a live handle. The synchronous visitor must not retain
/// the name, reenter the handle or unwind. Context must outlive the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_application_inventory(
    handle: *mut KbHandle,
    visit: Option<KbDeviceVisitor>,
    context: *mut std::ffi::c_void,
) -> u16 {
    // SAFETY: Caller guarantees exclusive access to a live handle when non-null.
    let (Some(handle), Some(visit)) = ((unsafe { handle.as_mut() }), visit) else {
        return Error::Invalid as u16;
    };
    managed(handle, |app, mode, _| {
        for entry in app.inventory(&mut |c, t| mode.activity_request(c, t))? {
            let d = entry.device;
            let name = d.name.as_deref().unwrap_or_default();
            let id = knightbus_sdk::config::number(&d.id)?;
            let registry = knightbus_sdk::config::number(&d.registry)?;
            // SAFETY: The borrowed name lives through this synchronous callback.
            if unsafe {
                visit(
                    context,
                    id,
                    registry,
                    d.vendor,
                    d.product,
                    name.as_ptr(),
                    name.len(),
                    entry.selectable.into(),
                )
            } != 0
            {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    })
}

/// Maintain the session and deliver attachment and error transitions.
/// # Safety
/// The handle is exclusively borrowed. Callbacks and context must remain live
/// throughout the call and must not unwind or reenter the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_application_poll(
    handle: *mut KbHandle,
    cancelled: KbCancelled,
    event: Option<KbDeviceEvent>,
    context: *mut std::ffi::c_void,
) -> u16 {
    // SAFETY: Caller guarantees exclusive access to a live handle when non-null.
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return Error::Invalid as u16;
    };
    managed(handle, |app, mode, activity| {
        let updates = app.poll(activity, &mut |c, t| mode.activity_request(c, t), &|| {
            cancelled.is_some_and(|probe| {
                // SAFETY: The caller guarantees a synchronous, non-unwinding callback.
                unsafe { probe(context) != 0 }
            })
        })?;
        if let Some(event) = event {
            for update in updates {
                let status = match update {
                    application::DeviceEvent::Attached => 0,
                    application::DeviceEvent::Failed(code) => code,
                };
                // SAFETY: Neither callback nor context escapes this call.
                unsafe { event(context, status) };
            }
        }
        Ok(())
    })
}
/// Borrow immutable response bytes; NULL is returned for a NULL buffer.
/// # Safety
/// The buffer must be live. Returned bytes expire at kb_buffer_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_buffer_data(buffer: *const KbBuffer) -> *const u8 {
    if buffer.is_null() {
        std::ptr::null()
    } else {
        // SAFETY: The ABI caller guarantees a live, aligned object and exclusive access where required.
        unsafe { (*buffer).0.as_ptr() }
    }
}
/// Return the response length, or zero for NULL.
/// # Safety
/// A non-NULL buffer must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_buffer_len(buffer: *const KbBuffer) -> usize {
    if buffer.is_null() {
        0
    } else {
        // SAFETY: The ABI caller guarantees a live, aligned object and exclusive access where required.
        unsafe { (*buffer).0.len() }
    }
}
/// Free a response independently of its originating handle. NULL is a no-op.
/// # Safety
/// A non-NULL buffer must originate here and be freed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_buffer_free(buffer: *mut KbBuffer) {
    if !buffer.is_null() {
        // SAFETY: The ABI contract transfers this uniquely owned, live allocation back exactly once.
        drop(unsafe { Box::from_raw(buffer) });
    }
}
/// Close the connection. Embedded close requests shutdown and waits for native
/// drain; Service close retires subscriptions and leaves forwarding running.
/// The handle is consumed even when cleanup returns an error; never retry close.
/// # Safety
/// A non-NULL handle must originate here, be exclusively owned and closed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kb_close(handle: *mut KbHandle) -> u16 {
    guard(|| {
        if handle.is_null() {
            return Ok(());
        }
        // SAFETY: The ABI contract transfers this uniquely owned, live allocation back exactly once.
        let mut handle = unsafe { Box::from_raw(handle) };
        let mode = &mut handle.mode;
        let cleanup = handle.activity.execute(
            knightbus_sdk::activity::Request::Stop {},
            knightbus_sdk::activity::MAX_TIMEOUT_MS,
            &mut |command, timeout| mode.activity_request(command, timeout),
            &|| false,
        );
        if let Mode::Embedded { runtime, .. } = &handle.mode {
            runtime.shutdown();
            runtime.join()?;
        }
        if let Mode::Host(host) = &mut handle.mode {
            host.close()?;
        }
        drop(handle);
        cleanup.map(|_| ())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_version_is_a_stable_nul_terminated_string() {
        // SAFETY: kb_version returns static NUL-terminated bytes owned by the library.
        let version = unsafe { std::ffi::CStr::from_ptr(kb_version()) };
        assert_eq!(version.to_str().unwrap(), VERSION);
        assert_eq!(kb_version(), kb_version());
    }
    use std::time::{Duration, Instant};
    #[test]
    fn c_header_matches_the_rust_contract() {
        let header = include_str!("../include/knightbus.h");
        for (name, value) in [
            ("KB_ABI_VERSION", ABI_VERSION as usize),
            ("KB_APPLICATION_VERSION", application::VERSION as usize),
            ("KB_JSON_VERSION", knightbus_sdk::json::VERSION as usize),
            (
                "KB_ACTIVITY_VERSION",
                knightbus_sdk::activity::VERSION as usize,
            ),
            ("KB_MAX_ACTIVITY_DEVICES", MAX_IMPORT_ATTACHMENTS),
            ("KB_MAX_JSON", knightbus_sdk::json::MAX_BYTES),
            ("KB_CONTROL_VERSION", CONTROL_VERSION as usize),
            ("KB_MAX_FRAME", ipc::MAX_FRAME),
            ("KB_MAX_CONFIG_BYTES", MAX_CONFIG_BYTES),
        ] {
            assert!(
                header
                    .lines()
                    .any(|line| line == format!("#define {name} {value}u")),
                "header drift: {name}"
            );
        }
    }
    #[test]
    fn handles_support_sequential_thread_migration() {
        fn assert_send<T: Send>() {}
        assert_send::<KbHandle>();
        assert_send::<KbBuffer>();
    }
    #[test]
    fn c_status_values_match_every_rust_error() {
        let header = include_str!("../include/knightbus.h");
        let statuses = header
            .split("typedef enum KbStatus {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap();
        let values: Vec<_> = statuses
            .split(',')
            .map(|entry| {
                let (name, value) = entry.trim().split_once('=').unwrap();
                (name.trim(), value.trim().parse::<u16>().unwrap())
            })
            .collect();
        assert_eq!(
            values,
            vec![
                ("KB_OK", 0),
                ("KB_INVALID", Error::Invalid as u16),
                ("KB_STATE", Error::State as u16),
                ("KB_UNSUPPORTED", Error::Unsupported as u16),
                ("KB_UNAVAILABLE", Error::Unavailable as u16),
                ("KB_DENIED", Error::Denied as u16),
                ("KB_NOT_FOUND", Error::NotFound as u16),
                ("KB_VERSION", Error::Version as u16),
                ("KB_DEADLINE", Error::Deadline as u16),
                ("KB_CANCELLED", Error::Cancelled as u16),
                ("KB_EXHAUSTED", Error::Exhausted as u16),
                ("KB_INTERNAL", Error::Internal as u16),
                ("KB_CLEANUP", Error::Cleanup as u16),
            ]
        );
    }
    #[test]
    fn version_null_and_panic_boundaries_are_explicit() {
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { kb_embedded_open(99, std::ptr::null(), 0, &mut out) },
            Error::Version as u16
        );
        assert!(out.is_null());
        assert_eq!(
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { kb_service_open(ABI_VERSION, std::ptr::null(), 10, &mut out) },
            Error::Invalid as u16
        );
        assert_eq!(
            guard(|| panic!("contained test panic")),
            Error::Internal as u16
        );
        // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
        assert_eq!(unsafe { kb_close(std::ptr::null_mut()) }, 0);
        // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
        assert_eq!(unsafe { kb_buffer_len(std::ptr::null()) }, 0);
    }
    #[test]
    fn typed_visitors_reject_null_handles() {
        // SAFETY: Null inputs are explicitly rejected without invoking any visitor.
        unsafe {
            let null = std::ptr::null_mut();
            assert_eq!(
                kb_application_inventory(null, None, std::ptr::null_mut()),
                Error::Invalid as u16
            );
            assert_eq!(
                kb_application_poll(null, None, None, std::ptr::null_mut()),
                Error::Invalid as u16
            );
        }
    }
    #[cfg(windows)]
    #[test]
    fn embedded_host_rejects_relative_paths_before_creating_state() {
        let path = b"relative";
        let mut handle = std::ptr::null_mut();
        // SAFETY: The path is live and handle is aligned writable output.
        let code =
            unsafe { kb_embedded_host_open(ABI_VERSION, path.as_ptr(), path.len(), &mut handle) };
        assert_eq!(code, Error::Invalid as u16);
        assert!(handle.is_null());
    }

    // A temporary application identity must not leave entries in the user's Keychain.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn managed_inventory_rejects_activity_and_never_uses_a_service() {
        let root = std::env::temp_dir().join(format!(
            "kb-application-{}",
            knightbus_transport::security::epoch().unwrap()
        ));
        let path = root.to_str().unwrap();
        let mut handle = std::ptr::null_mut();
        let mut output = std::ptr::null_mut();
        let poll = br#"{"operation":"poll"}"#;
        // SAFETY: Live byte ranges and aligned outputs. Each open is closed once.
        unsafe {
            assert_eq!(
                kb_application_open(
                    ABI_VERSION,
                    Role::Inventory as u32,
                    Preference::Automatic as u32,
                    path.as_ptr(),
                    path.len(),
                    std::ptr::null(),
                    0,
                    &mut handle
                ),
                0
            );
            assert!(matches!((*handle).mode, Mode::Host(_)));
            assert_eq!(
                kb_application_json(
                    handle,
                    application::VERSION,
                    poll.as_ptr(),
                    poll.len(),
                    None,
                    std::ptr::null_mut(),
                    &mut output
                ),
                Error::State as u16
            );
            assert!(output.is_null());
            assert_eq!(
                kb_call_json(
                    handle,
                    kb_json_version(),
                    poll.as_ptr(),
                    poll.len(),
                    3000,
                    &mut output
                ),
                Error::State as u16
            );
            assert_eq!(kb_close(handle), 0);
        }
        assert!(root.join("KnightBus").is_dir());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn embedded_host_closes_live_import_and_reopens_idle() {
        use knightbus_transport::security::{self, Identity};
        let root = std::env::temp_dir().join(format!("kb-host-{}", security::epoch().unwrap()));
        let path = root.to_str().unwrap();
        let peer = Identity::generate().unwrap();
        let request = format!(
            r#"{{"operation":"begin_import","peer":{{"certificate":"{}","fingerprint":"{}"}},"usb":"127.0.0.1:3337","control":"127.0.0.1:3338"}}"#,
            knightbus_sdk::service::hex(peer.certificate()),
            security::display_fingerprint(peer.peer())
        );
        let mut fingerprint = None;
        for first in [true, false] {
            let mut handle = std::ptr::null_mut();
            let mut output = std::ptr::null_mut();
            // SAFETY: All inputs remain live, output pointers are writable, and
            // each successful allocation is consumed once by its ABI destructor.
            unsafe {
                assert_eq!(
                    kb_embedded_host_open(ABI_VERSION, path.as_ptr(), path.len(), &mut handle),
                    0
                );
                let Reply::Host(host::Reply::Status(status)) = (*handle)
                    .mode
                    .activity_request(Command::Host(host::Request::Status), 3000)
                    .unwrap()
                else {
                    panic!()
                };
                assert_eq!(status.role, host::Role::Idle);
                assert!(!status.storage_consent_ready);
                assert_eq!(status.capture_ready, status.exporter);
                if first {
                    fingerprint = Some(status.fingerprint);
                    if status.importer {
                        assert_eq!(
                            kb_activity_json(
                                handle,
                                kb_activity_version(),
                                request.as_ptr(),
                                request.len(),
                                3000,
                                None,
                                std::ptr::null_mut(),
                                &mut output
                            ),
                            0
                        );
                        kb_buffer_free(output);
                    }
                } else {
                    assert_eq!(Some(status.fingerprint), fingerprint);
                }
                assert_eq!(kb_close(handle), 0);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_importer_opens_without_attaching_and_close_drains_it() {
        use knightbus_transport::security::{self, Identity, Store};
        let root = std::env::temp_dir().join(format!("kb-embedded-{}", security::epoch().unwrap()));
        Store::initialize(&root).unwrap();
        let peer = Identity::generate().unwrap();
        Store::open(&root)
            .unwrap()
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let config = format!(
            "role=importer\nstate={}\npeer={}\nusb=127.0.0.1:3337\ncontrol=127.0.0.1:3338\n",
            root.display(),
            security::display_fingerprint(peer.peer())
        );
        let mut handle = std::ptr::null_mut();
        // SAFETY: Config is readable for its full length and handle is aligned writable output.
        let opened =
            unsafe { kb_embedded_open(ABI_VERSION, config.as_ptr(), config.len(), &mut handle) };
        assert_eq!(opened, 0);
        assert!(!handle.is_null());
        let request = ipc::encode_request(&Request {
            version: CONTROL_VERSION,
            id: 1,
            deadline: 0,
            command: Command::Sessions,
        })
        .unwrap();
        let mut output = std::ptr::null_mut();
        // SAFETY: The newly opened handle is exclusively owned and both byte ranges remain live.
        let called = unsafe { kb_call(handle, request.as_ptr(), request.len(), 5000, &mut output) };
        assert_eq!(called, 0);
        // SAFETY: The ABI returned a live response allocation, retained until kb_buffer_free below.
        let bytes =
            unsafe { std::slice::from_raw_parts(kb_buffer_data(output), kb_buffer_len(output)) };
        assert!(
            matches!(ipc::decode_response(bytes).unwrap().result, Ok(Reply::Sessions(ids)) if ids.is_empty())
        );
        // SAFETY: This is the only close of the live embedded handle.
        assert_eq!(unsafe { kb_close(handle) }, 0);
        // SAFETY: Response storage has independent ownership and has not yet been freed.
        unsafe { kb_buffer_free(output) };
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn activity_facade_cancels_rolls_back_and_closes_owned_resources() {
        use knightbus_transport::security;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };
        let root = std::env::temp_dir().join(format!("kb-activity-{}", security::epoch().unwrap()));
        let _directory = ipc::private::Directory::open(&root).unwrap();
        let service = knightbus_sdk::service::Service::open_with_protection(
            &root.join("state"),
            knightbus_sdk::service::IdentityProtection::OwnerOnly,
        )
        .unwrap();
        let Reply::Host(host::Reply::Status(mut status)) = service
            .execute(
                Caller {
                    peer: PeerId([0; PEER_ID_BYTES]),
                    administrator: true,
                },
                Command::Host(host::Request::Status),
                u64::MAX,
            )
            .unwrap()
        else {
            panic!()
        };
        status.importer = true; // Model only the control contract; no driver or device is opened.
        let request = format!(
            r#"{{"operation":"begin_import","peer":{{"certificate":"{}","fingerprint":"{}"}},"usb":"127.0.0.1:3337","control":"127.0.0.1:3338"}}"#,
            status.certificate, status.fingerprint
        );
        let identity = format!(
            r#"{{"certificate":"{}","fingerprint":"{}"}}"#,
            status.certificate, status.fingerprint
        );
        #[cfg(unix)]
        let endpoint = root.join("socket");
        #[cfg(windows)]
        let endpoint = std::path::PathBuf::from(format!(
            r"\\.\pipe\kb-activity-{}",
            security::epoch().unwrap()
        ));
        let listener = ipc::local::Listener::bind(&endpoint).unwrap();
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let captured = tokens.clone();
        let worker =
            std::thread::spawn(move || {
                let end = Instant::now() + Duration::from_secs(5);
                let connection = loop {
                    if let Some(connection) = listener.accept().unwrap() {
                        break connection;
                    }
                    assert!(Instant::now() < end);
                };
                let _ = connection.serve(&ipc::local::Cancellation::default(), |_, command, _| {
                    match command {
                        Command::Info => Ok(Reply::Info {
                            version: CONTROL_VERSION,
                            epoch: 1,
                            now: 0,
                        }),
                        Command::Host(host::Request::Status) => {
                            Ok(Reply::Host(host::Reply::Status(status.clone())))
                        }
                        Command::Host(host::Request::Pair { .. }) => Ok(Reply::Done),
                        Command::Host(host::Request::LeaseImport { token, .. })
                        | Command::Host(host::Request::ReleaseImport { token }) => {
                            captured.lock().unwrap().push(token);
                            Ok(Reply::Done)
                        }
                        _ => Err(Error::Invalid),
                    }
                });
            });
        unsafe extern "C" fn cancelled(context: *mut std::ffi::c_void) -> u8 {
            // SAFETY: This test passes a live AtomicBool for every callback invocation.
            unsafe { &*context.cast::<AtomicBool>() }.load(Ordering::Relaxed) as u8
        }
        let mut flag = AtomicBool::new(false);
        let context = (&mut flag as *mut AtomicBool).cast();
        let mut handle = std::ptr::null_mut();
        let mut output = std::ptr::null_mut();
        let endpoint = endpoint.to_str().unwrap().as_bytes();
        // SAFETY: All pointers refer to live local allocations; handles/buffers are consumed once.
        unsafe {
            assert_eq!(kb_activity_version(), knightbus_sdk::activity::VERSION);
            assert_eq!(kb_identity_validate(identity.as_ptr(), identity.len()), 0);
            let extra = format!("{},\"extra\":true}}", &identity[..identity.len() - 1]);
            assert_eq!(
                kb_identity_validate(extra.as_ptr(), extra.len()),
                Error::Invalid as u16
            );
            assert_eq!(
                kb_identity_validate(std::ptr::null(), 0),
                Error::Invalid as u16
            );
            assert_eq!(
                kb_activity_json(
                    std::ptr::null_mut(),
                    1,
                    request.as_ptr(),
                    request.len(),
                    2000,
                    None,
                    std::ptr::null_mut(),
                    &mut output
                ),
                Error::Invalid as u16
            );
            assert_eq!(
                kb_service_open(ABI_VERSION, endpoint.as_ptr(), endpoint.len(), &mut handle),
                0
            );
            assert_eq!(
                kb_activity_json(
                    handle,
                    99,
                    request.as_ptr(),
                    request.len(),
                    2000,
                    Some(cancelled),
                    context,
                    &mut output
                ),
                Error::Version as u16
            );
            assert!(output.is_null());
            assert_eq!(
                kb_activity_json(
                    handle,
                    1,
                    request.as_ptr(),
                    request.len(),
                    2000,
                    Some(cancelled),
                    context,
                    &mut output
                ),
                0
            );
            kb_buffer_free(output);
            flag.store(true, Ordering::Relaxed);
            let poll = br#"{"operation":"poll"}"#;
            assert_eq!(
                kb_activity_json(
                    handle,
                    1,
                    poll.as_ptr(),
                    poll.len(),
                    2000,
                    Some(cancelled),
                    context,
                    &mut output
                ),
                Error::Cancelled as u16
            );
            assert!(output.is_null());
            flag.store(false, Ordering::Relaxed);
            assert_eq!(
                kb_activity_json(
                    handle,
                    1,
                    request.as_ptr(),
                    request.len(),
                    2000,
                    Some(cancelled),
                    context,
                    &mut output
                ),
                0
            );
            assert_eq!(kb_close(handle), 0);
            let response =
                std::slice::from_raw_parts(kb_buffer_data(output), kb_buffer_len(output));
            assert!(std::str::from_utf8(response).unwrap().contains("identity"));
            kb_buffer_free(output);
        }
        worker.join().unwrap();
        let tokens = tokens.lock().unwrap();
        assert_eq!(tokens.len(), 4);
        assert_eq!(tokens[0], tokens[1]);
        assert_eq!(tokens[2], tokens[3]);
        assert_ne!(tokens[0], tokens[2]);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ffi_service_negotiates_owns_results_and_rejects_replayed_ids() {
        let nonce = knightbus_transport::security::epoch().unwrap();
        let root = std::env::temp_dir().join(format!("kb-ffi-{nonce}"));
        let directory = ipc::private::Directory::open(&root).unwrap();
        #[cfg(unix)]
        let endpoint = root.join("socket");
        #[cfg(windows)]
        let endpoint = std::path::PathBuf::from(format!(r"\\.\pipe\kb-ffi-{nonce}"));
        let listener = ipc::local::Listener::bind(&endpoint).unwrap();
        let worker =
            std::thread::spawn(move || {
                let end = Instant::now() + Duration::from_secs(5);
                let connection = loop {
                    if let Some(connection) = listener.accept().unwrap() {
                        break connection;
                    }
                    assert!(Instant::now() < end);
                };
                let _ = connection.serve(&ipc::local::Cancellation::default(), |_, command, _| {
                    match command {
                        Command::Info => Ok(Reply::Info {
                            version: CONTROL_VERSION,
                            epoch: 42,
                            now: 100,
                        }),
                        Command::List => Ok(Reply::Devices(vec![])),
                        _ => Err(Error::Denied),
                    }
                });
            });
        let endpoint = endpoint.to_str().unwrap().as_bytes();
        let mut handle = std::ptr::null_mut();
        assert_eq!(
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { kb_service_open(ABI_VERSION, endpoint.as_ptr(), endpoint.len(), &mut handle) },
            0
        );
        let mut output = std::ptr::null_mut();
        let request = ipc::encode_request(&Request {
            version: CONTROL_VERSION,
            id: 7,
            deadline: 0,
            command: Command::List,
        })
        .unwrap();
        assert_eq!(
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { kb_call(handle, request.as_ptr(), request.len(), 5000, &mut output) },
            0
        );
        let response =
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { std::slice::from_raw_parts(kb_buffer_data(output), kb_buffer_len(output)) };
        assert_eq!(
            ipc::decode_response(response),
            Ok(Response {
                id: 7,
                result: Ok(Reply::Devices(vec![]))
            })
        );
        let owned = output;
        let json = br#"{"kind":"control","value":["list"]}"#;
        let mut json_output = std::ptr::null_mut();
        assert_eq!(
            // SAFETY: Inputs and handle remain live, output storage is writable.
            unsafe {
                kb_call_json(
                    handle,
                    knightbus_sdk::json::VERSION,
                    json.as_ptr(),
                    json.len(),
                    5000,
                    &mut json_output,
                )
            },
            0
        );
        // SAFETY: Buffer was returned above and remains owned until freed below.
        let value = unsafe {
            std::slice::from_raw_parts(kb_buffer_data(json_output), kb_buffer_len(json_output))
        };
        assert_eq!(value, br#"{"devices":[]}"#);
        // SAFETY: Free the only owned reference once.
        unsafe {
            kb_buffer_free(json_output);
        }
        assert_eq!(
            // SAFETY: Valid input, deliberately incompatible JSON version.
            unsafe {
                kb_call_json(
                    handle,
                    knightbus_sdk::json::VERSION + 1,
                    json.as_ptr(),
                    json.len(),
                    5000,
                    &mut json_output,
                )
            },
            Error::Version as u16
        );
        assert!(json_output.is_null());
        let denied = br#"{"kind":"control","value":["shutdown"]}"#;
        assert_eq!(
            // SAFETY: Valid request and writable output; target rejects this operation.
            unsafe {
                kb_call_json(
                    handle,
                    knightbus_sdk::json::VERSION,
                    denied.as_ptr(),
                    denied.len(),
                    5000,
                    &mut json_output,
                )
            },
            Error::Denied as u16
        );
        assert!(json_output.is_null());
        assert_eq!(
            // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
            unsafe { kb_call(handle, request.as_ptr(), request.len(), 5000, &mut output) },
            Error::Invalid as u16
        );
        assert!(output.is_null());
        // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
        assert_eq!(unsafe { kb_close(handle) }, 0);
        // Response storage survives closing its connection.
        // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
        assert!(unsafe { kb_buffer_len(owned) } > 0);
        // SAFETY: The test owns the input slices and live handles; null cases are explicitly supported by the ABI.
        unsafe {
            kb_buffer_free(owned);
        }
        worker.join().unwrap();
        drop(directory);
        std::fs::remove_dir_all(root).unwrap();
    }
}
