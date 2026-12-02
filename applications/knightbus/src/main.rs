//! Standalone KnightBus management frontend.
#![forbid(unsafe_code)]
fn main() {
    knightbus_sdk::core::diagnostics::stderr();
    knightbus_sdk::cli::main();
}
