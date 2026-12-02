//! Compile-time product version shared by every KnightBus frontend.
use std::{env, path::PathBuf};
mod build_support;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_support.rs");
    println!("cargo:rerun-if-env-changed=KNIGHTBUS_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=KNIGHTBUS_RELEASE");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let metadata = build_support::git_metadata(&root);
    for path in metadata.watched {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let commit = env::var("KNIGHTBUS_GIT_COMMIT").ok().or(metadata.commit);
    let release = match env::var("KNIGHTBUS_RELEASE").as_deref() {
        Ok("1") => true,
        Ok("0") | Err(_) => false,
        _ => panic!("KNIGHTBUS_RELEASE must be 0 or 1"),
    };
    let version = build_support::version(
        &env::var("CARGO_PKG_VERSION").unwrap(),
        commit.as_deref(),
        release,
    )
    .expect("invalid KnightBus build metadata");
    println!("cargo:rustc-env=KNIGHTBUS_BUILD_VERSION={version}");
}
