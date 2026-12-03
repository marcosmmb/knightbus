//! Native importer integration entry point.
#![forbid(unsafe_code)]
#[cfg(target_os = "macos")]
#[path = "../../native-importer.rs"]
mod common;
#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    common::run(&knightbus_macos_importer::native::Provider)
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("This native integration entry point requires macos.");
    std::process::exit(1);
}
