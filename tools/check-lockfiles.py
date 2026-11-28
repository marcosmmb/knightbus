#!/usr/bin/env python3
"""Ensure separately built products resolve the workspace's shared dependencies."""
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
LOCKFILES = ("applications/knightbus-desktop/Cargo.lock", "tests/fuzz/Cargo.lock")


def packages(path):
    return {
        (p["name"], p["version"], p.get("source")): p
        for p in tomllib.loads(path.read_text())["package"]
    }


def main():
    root = packages(ROOT / "Cargo.lock")
    for name in LOCKFILES:
        other = packages(ROOT / name)
        # Different semver-incompatible lines can legitimately be used by
        # different products (for example getrandom 0.2 and 0.3).
        def release_line(key):
            name, version, source = key
            major, minor, *_ = version.split(".")
            return name, (major, minor) if major == "0" else (major,), source

        common_lines = {release_line(k) for k in root} & {release_line(k) for k in other}
        for key in root.keys() | other.keys():
            if release_line(key) not in common_lines:
                continue
            if key not in root or key not in other:
                raise SystemExit(f"{name} disagrees with the workspace on shared dependency {key}")
            if root[key].get("checksum") != other[key].get("checksum"):
                raise SystemExit(f"{name} has a different checksum for {key}")
    print("Shared dependency versions and checksums agree.")


if __name__ == "__main__":
    main()
