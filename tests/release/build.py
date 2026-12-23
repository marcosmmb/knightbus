#!/usr/bin/env python3
"""Build native components and stage their GitHub downloads."""
import argparse
import os
import platform
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import release
import release_assets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    parser.add_argument("--expected-target", help="Reject a runner with the wrong native architecture")
    parser.add_argument("--release-version", action="store_true")
    args = parser.parse_args()
    target = release.TARGETS.get((platform.system(), platform.machine().lower()))
    if not target or (args.expected_target and target != args.expected_target):
        parser.error("Native runner architecture does not match the artifact target")

    flags = []
    identity = profile = None
    if args.release_version:
        flags.append("--release-version")
        tag = "v" + release.VERSION
        if (os.environ.get("GITHUB_ACTIONS") == "true"
                and not release.output("git", "tag", "--list", tag)):
            # Validate a local tag now. Only the publisher can create a remote tag.
            release.run("git", "tag", tag, "HEAD")
        system = release_assets.PLATFORMS[target][0]
        signing = release_assets.signing_policy()[system]
        if signing == "developer-id-notarized":
            identity = os.environ["MAC_IDENTITY"]
            profile = os.environ["MAC_NOTARY_PROFILE"]
            flags.extend(["--sign", identity, "--team-id", os.environ["MAC_TEAM_ID"],
                          "--notary-profile", profile])
        elif signing == "authenticode":
            flags.extend(["--windows-certificate", os.environ["WINDOWS_CERTIFICATE"],
                          "--timestamp-url", os.environ["WINDOWS_TIMESTAMP_URL"]])
        else:
            flags.append("--allow-unsigned")
    for component in release_assets.components(target):
        subprocess.run([sys.executable, str(ROOT / "tools/release.py"), "--component", component,
                        "--target-dir", str(args.target_dir), "--output", str(args.output / component),
                        *flags], check=True, cwd=ROOT)
    release_assets.stage(args.output.resolve(), target, identity, profile)


if __name__ == "__main__":
    main()
