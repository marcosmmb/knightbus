//! One logging facade for libraries; applications choose the logging destination.
pub use log::{debug, error, info, warn};

struct Stderr;
impl log::Log for Stderr {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }
    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            use std::io::Write;
            // Logging must never panic a device worker when its bounded log fills.
            let _ = writeln!(
                std::io::stderr().lock(),
                "level={} {}",
                record.level(),
                record.args()
            );
        }
    }
    fn flush(&self) {}
}
/// Install the standalone applications' logger. Embedded users can install their
/// own `log` subscriber instead; an existing logger is never replaced.
/// Set KNIGHTBUS_LOG=debug before launch to include bounded operation diagnostics.
pub fn stderr() {
    static LOGGER: Stderr = Stderr;
    if log::set_logger(&LOGGER).is_ok() {
        let level = if std::env::var("KNIGHTBUS_LOG").as_deref() == Ok("debug") {
            log::LevelFilter::Debug
        } else {
            log::LevelFilter::Info
        };
        log::set_max_level(level);
    }
}
/// Preserve an OS error category locally while returning a stable wire error.
/// The operation is a static label; paths, credentials and payloads are omitted.
pub fn io_error(operation: &'static str, error: &std::io::Error) -> crate::Error {
    warn!("operation={operation} kind={:?}", error.kind());
    match error.kind() {
        std::io::ErrorKind::NotFound => crate::Error::NotFound,
        std::io::ErrorKind::PermissionDenied => crate::Error::Denied,
        _ => crate::Error::Unavailable,
    }
}

/// Bounded operation context for internal diagnostics; never derived from peer text.
#[derive(Clone, Copy, Debug)]
pub enum FailurePhase {
    /// Establishing a network connection.
    SocketConnect,
    /// Configuring or registering a socket.
    SocketSetup,
    /// Waiting for network readiness.
    SocketWait,
    /// Negotiating encrypted transport.
    TlsHandshake,
    /// Checking the enrolled identity and negotiated protocol.
    TlsIdentity,
    /// Opening a physical device or interface.
    NativeOpen,
    /// Reading OS-provided descriptors.
    NativeDescriptors,
    /// Sending a native control request.
    NativeControl,
    /// Preparing endpoint resources.
    NativePipe,
    /// Resetting a physical device.
    NativeReset,
    /// Requesting cancellation without claiming retirement.
    NativeCancel,
    /// Creating native synchronization resources.
    NativeEvent,
    /// Submitting an operating-system request.
    NativeSubmit,
    /// Receiving an operating-system completion.
    NativeCompletion,
    /// Enumerating native device interfaces.
    NativeEnumeration,
}
/// Retain the OS kind and numeric code locally while preserving the caller's
/// existing public error. Error text may contain paths or peer bytes and is omitted.
pub fn io_failure(
    phase: FailurePhase,
    error: &std::io::Error,
    public: crate::Error,
) -> crate::Error {
    debug!(target: "knightbus::operation",
        "event=operation_failed phase={phase:?} kind={:?} native_code={:?} error={public:?}",
        error.kind(), error.raw_os_error());
    public
}
/// Retain a numeric native result without NSError descriptions or other unbounded text.
/// Debug-level diagnostics do not amplify anonymous failures into normal audit logs.
pub fn native_failure(
    phase: FailurePhase,
    code: Option<i64>,
    public: crate::Error,
) -> crate::Error {
    debug!(target: "knightbus::operation",
        "event=operation_failed phase={phase:?} native_code={code:?} error={public:?}");
    public
}
/// Record a policy/protocol phase without adding private material to the wire error.
pub fn failure(phase: FailurePhase, public: crate::Error) -> crate::Error {
    native_failure(phase, None, public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    struct Capture(Mutex<Vec<String>>);
    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
        fn flush(&self) {}
    }
    #[test]
    fn operation_diagnostics_preserve_codes_and_omit_unbounded_private_text() {
        const MAX_TEST_RECORD_BYTES: usize = 256;
        static LOG: Capture = Capture(Mutex::new(Vec::new()));
        log::set_logger(&LOG).unwrap();
        log::set_max_level(log::LevelFilter::Debug);
        let private = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PRIVATE_PEER_PAYLOAD".repeat(4096),
        );
        assert_eq!(
            io_failure(FailurePhase::TlsHandshake, &private, crate::Error::Denied),
            crate::Error::Denied
        );
        let native = std::io::Error::from_raw_os_error(5);
        assert_eq!(
            io_failure(
                FailurePhase::SocketConnect,
                &native,
                crate::Error::Unavailable
            ),
            crate::Error::Unavailable
        );
        assert_eq!(
            native_failure(FailurePhase::NativeSubmit, Some(1234), crate::Error::Denied),
            crate::Error::Denied
        );
        let records = LOG.0.lock().unwrap();
        assert!(
            records.iter().any(
                |line| line.contains("phase=TlsHandshake") && line.contains("kind=InvalidData")
            )
        );
        assert!(records.iter().any(
            |line| line.contains("phase=SocketConnect") && line.contains("native_code=Some(5)")
        ));
        assert!(
            records
                .iter()
                .any(|line| line.contains("phase=NativeSubmit")
                    && line.contains("native_code=Some(1234)"))
        );
        assert!(records.iter().all(
            |line| line.len() < MAX_TEST_RECORD_BYTES && !line.contains("PRIVATE_PEER_PAYLOAD")
        ));
    }
}
