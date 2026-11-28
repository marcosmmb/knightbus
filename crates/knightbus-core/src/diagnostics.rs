//! One logging facade for libraries; applications choose the logging destination.
pub use log::{debug, error, info, warn};

struct Stderr;
impl log::Log for Stderr {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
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
pub fn stderr() {
    static LOGGER: Stderr = Stderr;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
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
