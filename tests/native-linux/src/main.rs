//! Native importer integration entry point.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
#[path = "../../native-importer.rs"]
mod common;
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    common::run(&knightbus_linux_importer::native::Provider)
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This native integration entry point requires linux.");
    std::process::exit(1);
}
