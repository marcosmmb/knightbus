use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub struct GitMetadata {
    pub commit: Option<String>,
    pub watched: Vec<PathBuf>,
}

/// Source archives nested inside another checkout must not inherit its identity.
pub fn git_metadata(root: &Path) -> GitMetadata {
    let mut metadata = GitMetadata {
        commit: None,
        watched: Vec::new(),
    };
    let Ok(root) = root.canonicalize() else {
        return metadata;
    };
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|out| out.trim().to_owned())
    };
    let top = git(&["rev-parse", "--show-toplevel"])
        .and_then(|path| PathBuf::from(path).canonicalize().ok());
    if top.as_ref() != Some(&root) {
        return metadata;
    }
    metadata.commit = git(&["rev-parse", "--short=7", "HEAD"]);
    let path = |name: &str| git(&["rev-parse", "--git-path", name]).map(|value| root.join(value));
    if let Some(head) = path("HEAD").filter(|p| p.exists()) {
        metadata.watched.push(head);
    }
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(reference) = path(&branch)
    {
        if reference.exists() {
            // A loose ref change or its removal during packing invalidates this.
            metadata.watched.push(reference);
        } else {
            if let Some(packed) = path("packed-refs").filter(|p| p.exists()) {
                metadata.watched.push(packed);
            }
            // A commit on a packed-only branch creates a loose ref. Watch its
            // nearest existing parent, never a nonexistent path or source tree.
            if let Some(parent) = reference.ancestors().skip(1).find(|p| p.is_dir()) {
                metadata.watched.push(parent.to_owned());
            }
        }
    }
    metadata
}

pub fn version(base: &str, commit: Option<&str>, release: bool) -> Result<String, &'static str> {
    if release {
        return Ok(format!("v{base}"));
    }
    const SHORT_HASH: usize = 7;
    const FULL_HASH: usize = 40;
    let commit = match commit {
        Some(value)
            if (SHORT_HASH..=FULL_HASH).contains(&value.len())
                && value.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            &value[..SHORT_HASH]
        }
        Some(_) => return Err("commit must be 7–40 hexadecimal characters"),
        None => "unknown",
    };
    Ok(format!("v{base}-{}", commit.to_ascii_lowercase()))
}
