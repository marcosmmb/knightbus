#!/usr/bin/env python3
"""Prepare a version-only GitHub PR or verify its exact merge result."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = "applications/knightbus-desktop"
MANIFESTS = ("Cargo.toml", f"{DESKTOP}/Cargo.toml", f"{DESKTOP}/tauri.conf.json")
LOCKFILES = ("Cargo.lock", f"{DESKTOP}/Cargo.lock", "tests/fuzz/Cargo.lock")
PREFIX = "release/v"
NUMBER = r"(0|[1-9][0-9]*)"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-rc\.([1-9][0-9]*))?")


def order(version):
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("Expected VERSION=X.Y.Z or VERSION=X.Y.Z-rc.N")
    major, minor, patch, candidate = match.groups()
    return int(major), int(minor), int(patch), candidate is None, int(candidate or 0)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, encoding="utf-8").strip()


def read(ref, name):
    return subprocess.check_output(["git", "show", f"{ref}:{name}"], cwd=ROOT).decode()


def bump_lock(text, old, new):
    # Preserve Cargo's formatting and every registry dependency, even a
    # same-named package with the same version as a local workspace crate.
    blocks = text.split("[[package]]")
    result = [blocks[0]]
    for block in blocks[1:]:
        package = tomllib.loads(block)
        if "source" not in package and package["name"] != "knightbus-fuzz":
            if not package["name"].startswith("knightbus") or package["version"] != old:
                raise ValueError(f"Unexpected local package {package['name']} {package['version']}")
            block = block.replace(f'version = "{old}"', f'version = "{new}"', 1)
        result.append(block)
    return "[[package]]".join(result)


def changes(base, version):
    result = {path: read(base, path) for path in MANIFESTS}
    workspace, desktop, tauri = MANIFESTS
    old = tomllib.loads(result[workspace])["workspace"]["package"]["version"]
    if order(version) <= order(old):
        raise ValueError(f"Version must be newer than {old}")
    if (tomllib.loads(result[desktop])["package"]["version"] != old
            or json.loads(result[tauri])["version"] != old):
        raise ValueError("Desktop and workspace versions disagree")
    for path, text in result.items():
        prefix = '  "version": ' if path == tauri else "version = "
        result[path], count = re.subn(rf'^{prefix}"{re.escape(old)}"', f'{prefix}"{version}"', text, flags=re.M)
        if count != 1:
            raise ValueError(f"Expected one product version in {path}")
    for path in LOCKFILES:
        result[path] = bump_lock(read(base, path), old, version)
    return result


def verify(branch):
    if not branch.startswith(PREFIX):
        raise ValueError("Expected release/v<version> branch")
    version = branch.removeprefix(PREFIX)
    expected = changes("HEAD^1", version)
    diff = ("diff", "--no-renames", "HEAD^1", "HEAD")
    if set(git(*diff, "--name-only").splitlines()) != set(expected) or git(*diff, "--summary"):
        raise ValueError("Release must change only the existing version files")
    for path, content in expected.items():
        if read("HEAD", path) != content:
            raise ValueError(f"Unexpected release changes in {path}")
    tag = "v" + version
    if git("tag", "--list", tag) and git("rev-parse", f"refs/tags/{tag}^{{commit}}") != git("rev-parse", "HEAD"):
        raise ValueError(f"{tag} already points to another commit")
    return tag


def prepare(version, preview):
    order(version)
    branch = PREFIX + version
    tag = "v" + version
    if preview:
        files = changes("HEAD", version)
        print(f"Preview from HEAD for {branch} -> main ({tag})", *files, sep="\n")
        return
    if git("status", "--porcelain"):
        raise ValueError("Commit or stash changes before creating a release PR")
    remote = git("remote", "get-url", "origin")
    match = re.fullmatch(r"(?:https://github.com/|git@github.com:|ssh://git@github.com/)([\w.-]+/[\w.-]+?)(?:\.git)?", remote)
    if not match or git("remote", "get-url", "--push", "origin") != remote:
        raise ValueError("Expected a single GitHub origin for fetching and pushing")
    repo = match[1]
    permission = subprocess.check_output(
        ["gh", "repo", "view", repo, "--json", "viewerPermission", "--jq", ".viewerPermission"],
        encoding="utf-8",
    ).strip()
    if permission not in ("WRITE", "MAINTAIN", "ADMIN"):
        raise ValueError(f"GitHub write access required for {repo}")
    git("fetch", "--tags", "origin", "refs/heads/main:refs/remotes/origin/main")
    base = git("rev-parse", "refs/remotes/origin/main")
    workflow = ".github/workflows/publish-release.yml"
    if not git("ls-tree", "--name-only", base, "--", workflow):
        raise ValueError("Merge the publication workflow into main before preparing a release")
    if git("tag", "--list", tag) or git("ls-remote", "origin", "refs/heads/" + branch):
        raise ValueError("Release branch or tag already exists")
    files = changes(base, version)
    title = f"Release KnightBus {tag}"
    channel = "prerelease" if "-rc." in version else "stable release"
    notes = subprocess.check_output([
        "gh", "api", f"repos/{repo}/releases/generate-notes", "-f", f"tag_name={tag}",
        "-f", f"target_commitish={base}", "--jq", ".body",
    ], encoding="utf-8")
    body = f"Merging publishes a {channel} after native package checks pass.\n\n{notes}"
    git("switch", "--no-track", "-c", branch, base)
    for path, content in files.items():
        (ROOT / path).write_bytes(content.encode())
    git("commit", "-m", title, "--", *files)
    verify(branch)
    git("push", "-u", f"--force-with-lease=refs/heads/{branch}:", "origin", f"HEAD:refs/heads/{branch}")
    subprocess.run(["gh", "pr", "create", "--repo", repo, "--base", "main", "--head", branch,
                    "--title", title, "--body-file", "-"], input=body, text=True, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "preview", "verify"))
    action = parser.parse_args().action
    try:
        if action == "verify":
            print(verify(os.environ["RELEASE_BRANCH"]))
        else:
            prepare(os.environ.get("VERSION", ""), action == "preview")
    except ValueError as error:
        parser.error(str(error))
