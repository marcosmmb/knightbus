//! Compile-time product version shared by every KnightBus frontend.
use std::{env, path::PathBuf, process::Command};
mod build_support;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_support.rs");
    println!("cargo:rerun-if-env-changed=KNIGHTBUS_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=KNIGHTBUS_RELEASE");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&root)
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|out| out.trim().to_owned())
    };
    // Git worktrees use a .git file and may keep branch refs in the common dir.
    for name in ["HEAD".to_owned(), "packed-refs".to_owned()]
        .into_iter()
        .chain(git(&["symbolic-ref", "-q", "HEAD"]))
    {
        if let Some(path) = git(&["rev-parse", "--git-path", &name]) {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
    }
    let commit = env::var("KNIGHTBUS_GIT_COMMIT")
        .ok()
        .or_else(|| git(&["rev-parse", "--short=7", "HEAD"]));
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
