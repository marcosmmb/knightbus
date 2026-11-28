//! Standalone KnightBus management frontend.
fn main() {
    knightbus_sdk::core::diagnostics::stderr();
    knightbus_sdk::cli::main();
}
