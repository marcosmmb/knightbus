//! Panic-contained C ABI over the shared SDK.
#![deny(unsafe_code)]
#[allow(unsafe_code)]
mod abi;
pub use abi::*;
