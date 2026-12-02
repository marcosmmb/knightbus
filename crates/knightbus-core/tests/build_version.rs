//! Build metadata formatting is independent of optimization and protocol versions.
#[path = "../build_support.rs"]
mod build_support;

#[test]
fn development_versions_follow_the_project_version_and_commit() {
    for base in ["0.1.0", "1.2.3"] {
        assert_eq!(
            build_support::version(base, Some("512514d12345678"), false).unwrap(),
            format!("v{base}-512514d")
        );
        assert_eq!(
            build_support::version(base, None, true).unwrap(),
            format!("v{base}")
        );
        assert_eq!(
            build_support::version(base, None, false).unwrap(),
            format!("v{base}-unknown")
        );
    }
    for invalid in ["", "abcdef", "HEAD", "512514d\nFORGED"] {
        assert!(build_support::version("0.1.0", Some(invalid), false).is_err());
    }
}

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
// Windows wall clocks can return the same timestamp to concurrent test threads.
static NEXT_REPOSITORY: AtomicU64 = AtomicU64::new(0);
struct Repository(PathBuf);
impl Repository {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "kb-provenance-{}-{}-{}",
            std::process::id(),
            NEXT_REPOSITORY.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        git(&root, &["init", "-q"]);
        git(
            &root,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "fixture",
            ],
        );
        Self(root)
    }
}
impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn git(root: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().into()
}

#[test]
fn git_provenance_requires_the_actual_project_root() {
    let repo = Repository::new();
    let own = build_support::git_metadata(&repo.0);
    assert_eq!(
        own.commit,
        Some(git(&repo.0, &["rev-parse", "--short=7", "HEAD"]))
    );
    assert!(own.watched.iter().all(|p| p.exists()));
    assert!(!own.watched.iter().any(|p| p.ends_with("packed-refs")));
    let vendored = repo.0.join("vendor/project");
    std::fs::create_dir_all(&vendored).unwrap();
    let inherited = build_support::git_metadata(&vendored);
    assert!(inherited.commit.is_none());
    assert!(inherited.watched.is_empty());
    // An explicit archive override still produces the original project's stamp.
    assert_eq!(
        build_support::version("1.2.3", Some("abcdef0123456789"), false).unwrap(),
        "v1.2.3-abcdef0"
    );
    assert!(
        build_support::git_metadata(&repo.0.join("missing"))
            .commit
            .is_none()
    );
}

#[test]
fn git_metadata_tracks_packed_refs_worktrees_and_detached_heads() {
    let repo = Repository::new();
    git(&repo.0, &["pack-refs", "--all", "--prune"]);
    let packed = build_support::git_metadata(&repo.0);
    assert!(packed.watched.iter().any(|p| p.ends_with("packed-refs")));
    assert!(packed.watched.iter().any(|p| p.is_dir()));
    assert!(packed.watched.iter().all(|p| p.exists()));
    let worktree = repo.0.join("worktree");
    git(
        &repo.0,
        &["worktree", "add", "--detach", worktree.to_str().unwrap()],
    );
    let linked = build_support::git_metadata(&worktree);
    assert_eq!(linked.commit, packed.commit);
    assert_eq!(linked.watched.len(), 1);
    assert!(linked.watched[0].ends_with("HEAD"));
    git(
        &repo.0,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "next",
        ],
    );
    let changed = build_support::git_metadata(&repo.0);
    assert_ne!(changed.commit, packed.commit);
    assert!(changed.watched.iter().all(|p| p.exists()));
    git(&repo.0, &["checkout", "--detach", "-q"]);
    let detached = build_support::git_metadata(&repo.0);
    assert_eq!(detached.commit, changed.commit);
    assert_eq!(detached.watched.len(), 1);
}
