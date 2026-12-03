//! Compile the native controller bridge only for macOS targets.
fn main() {
    println!("cargo:rerun-if-changed=src/controller.m");
    println!("cargo:rerun-if-changed=src/controller.h");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/controller.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Werror")
            .compile("knightbus_macos_controller");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=IOUSBHost");
    }
}
