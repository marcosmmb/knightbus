//! Bounded native-device operations over a supervisor-owned private channel.
//!
//! The broker has no network listener, credentials, pairing or remote policy.
//! Native owners remain here until actual retirement, including after worker EOF.
#![forbid(unsafe_code)]
/// Nonblocking backend proxies in the unprivileged service.
pub mod client;
mod native;
mod queue;
/// Native ownership and independent validation in the privileged supervisor.
pub mod server;
mod wire;
