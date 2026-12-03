//! Compile the native controller bridge only for macOS targets.
fn main() {
    println!("cargo:rerun-if-changed=src/controller.m");
    println!("cargo:rerun-if-changed=src/controller.h");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // Match the desktop's supported macOS baseline instead of requiring
        // whatever SDK happens to be installed on the build machine.
        const DEFAULT_MACOS_TARGET: &str = "13.0";
        const DEPLOYMENT_VARIABLE: &str = "MACOSX_DEPLOYMENT_TARGET";
        println!("cargo:rerun-if-env-changed={DEPLOYMENT_VARIABLE}");
        let deployment =
            std::env::var(DEPLOYMENT_VARIABLE).unwrap_or_else(|_| DEFAULT_MACOS_TARGET.to_owned());
        cc::Build::new()
            .env(DEPLOYMENT_VARIABLE, deployment)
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
