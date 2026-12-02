#![forbid(unsafe_code)]
use knightbus_core::Clock;
use std::time::Instant;

/// Monotonic clock for either standalone hosting adapter.
pub struct Mono(Instant);
impl Default for Mono {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl Clock for Mono {
    fn now(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }
}
