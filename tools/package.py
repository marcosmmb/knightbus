#!/usr/bin/env python3
"""Build the real applications into a portable platform directory and ZIP archive."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tomllib
sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_driver
import windows_sign

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
# NSIS numeric resources and Apple's bundle version fields cannot contain RC suffixes.
NUMERIC_VERSION = VERSION.partition("-")[0]

MACOS_MINIMUM = "13.0"
DRIVER_FILES = tuple(windows_driver.DRIVER_HASHES)

def helper_identifier(name):
    constant = {"knightbusd": "DAEMON_IDENTIFIER", "knightbus-launcher": "LAUNCHER_IDENTIFIER"}.get(name)
    if constant is None:
        return []
    definitions = (ROOT / "crates/knightbus-sdk/src/macos.rs").read_text()
    identifier = re.search(rf'^pub const {constant}: &str = "([a-z0-9.]+)";', definitions, re.MULTILINE)
    if not identifier:
        raise ValueError("Missing helper signing identifier")
    return ["--identifier", identifier[1]]

def verify_driver(source):
    windows_driver.verify(source)


def run(*args, **kwargs):
    subprocess.run(args, check=True, cwd=ROOT, **kwargs)

def product_version(binary):
    """Use the built product's stamp, including when packaging with --skip-build."""
    text = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True).stdout.strip()
    match = re.fullmatch(r"KnightBus (?:daemon |Desktop )?(v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?(?:-[0-9a-f]{7}|-unknown)?)", text)
    if not match:
        raise ValueError("The built CLI did not report a valid KnightBus version")
    return match[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--release-version", action="store_true", help="Build an official version without a Git suffix; cargo --release alone remains a development build")
    parser.add_argument("--driver-package", type=Path, help="Prepared pinned usbip-win2 package with source/notices (otherwise downloaded automatically); requires SignTool")
    parser.add_argument("--sign", help="Developer ID Application identity for macOS release signing")
    parser.add_argument("--team-id", help="Ten-character Apple Team ID pinned into privileged helpers")
    parser.add_argument("--notary-profile", help="Keychain profile for notarytool; requires --sign")
    parser.add_argument("--windows-certificate", help="SHA-1 thumbprint of the Windows code-signing certificate")
    parser.add_argument("--timestamp-url", help="RFC 3161 timestamp service URL for Windows release signing")
    args = parser.parse_args()
    output, target = args.output.resolve(), args.target_dir.resolve()
    if output.exists():
        parser.error("Output already exists; select a new directory to preserve prior artifacts")
    system = platform.system()
    if system not in ("Darwin", "Windows", "Linux"):
        parser.error("Native packages currently support macOS, Windows and Linux")
    if system == "Windows" and platform.machine().lower() not in ("amd64", "x86_64"):
        parser.error("The pinned signed USB/IP driver supports Windows x64 only")
    if bool(args.sign) != bool(args.team_id) or (args.notary_profile and not args.sign):
        parser.error("Release signing requires --sign and --team-id together")
    if args.team_id and (len(args.team_id) != 10 or not all(c.isascii() and (c.isupper() or c.isdigit()) for c in args.team_id)):
        parser.error("Invalid Apple Team ID")
    if args.sign and system != "Darwin":
        parser.error("--sign is currently supported on macOS")
    if args.sign and args.skip_build:
        parser.error("Signed packages must rebuild to pin the Team ID")
    if args.windows_certificate:
        if system != "Windows" or len(args.windows_certificate) != 40 or not all(c in "0123456789abcdefABCDEF" for c in args.windows_certificate):
            parser.error("Windows signing requires a 40-digit certificate thumbprint on Windows")
        if not args.timestamp_url or not args.timestamp_url.startswith("https://"):
            parser.error("Windows signing requires an HTTPS --timestamp-url")
    elif args.timestamp_url:
        parser.error("--timestamp-url requires --windows-certificate")
    if args.release_version and not (args.sign if system == "Darwin" else args.windows_certificate):
        parser.error("Official releases require publisher signing; omit --release-version for development packages")
    if args.driver_package:
        if system != "Windows": parser.error("--driver-package is only supported on Windows")
        verify_driver(args.driver_package.absolute())
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    env["KNIGHTBUS_RELEASE"] = "1" if args.release_version else "0"
    env.pop("KNIGHTBUS_TEAM_ID", None)
    if args.team_id:
        env["KNIGHTBUS_TEAM_ID"] = args.team_id
    def sign(path):
        options = ["--options", "runtime", "--timestamp"] if args.sign else []
        run("codesign", "--force", "--sign", args.sign or "-", *options, *helper_identifier(path.name), str(path))
        run("codesign", "--verify", "--strict", "--all-architectures", str(path))
    def sign_windows(path):
        if args.windows_certificate:
            windows_sign.sign(path, args.windows_certificate, args.timestamp_url, command=run)
    if not args.skip_build:
        run("cargo", "build", "--release", "--locked", "-p", "knightbus", "-p", "knightbusd", "--features", "knightbus-sdk/mdns", env=env)
        run("cargo", "build", "--release", "--locked", "--manifest-path", "applications/knightbus-desktop/Cargo.toml", env=env)
        if system == "Darwin":
            run("clang", "-Wall", "-Wextra", "-Werror", "-O2", f"-mmacosx-version-min={MACOS_MINIMUM}", "applications/knightbusd/src/launcher.c", "-lbsm", "-o", str(target / "release/knightbus-launcher"))
    release = target / "release"
    suffix = ".exe" if system == "Windows" else ""
    build_version = product_version(release / ("knightbus" + suffix))
    if build_version != "v" + VERSION and not build_version.startswith("v" + VERSION + "-"):
        raise ValueError("Built CLI and workspace package versions do not match")
    if (build_version == "v" + VERSION) != args.release_version:
        raise ValueError("Built product stamp disagrees with --release-version; rebuild with the intended release policy")
    for name in ("knightbusd", "knightbus-desktop"):
        if product_version(release / (name + suffix)) != build_version:
            raise ValueError("All packaged applications must have the same build version")
    output.mkdir(parents=True)
    (output / "BUILD_VERSION").write_text(build_version + "\n")
    for name in ("knightbus", "knightbusd"):
        shutil.copy2(release / (name + suffix), output)
    if system == "Darwin":
        shutil.copy2(release / "knightbus-launcher", output)
        contents = output / "KnightBus.app" / "Contents"
        executable = contents / "MacOS"
        executable.mkdir(parents=True)
        shutil.copy2(release / "knightbus-desktop", executable)
        shutil.copy2(release / "knightbus", executable)
        shutil.copy2(release / "knightbusd", executable)
        shutil.copy2(release / "knightbus-launcher", executable)
        sign(executable / "knightbus-launcher")
        sign(executable / "knightbus")
        sign(executable / "knightbusd")
        info = dict(CFBundleName="KnightBus", CFBundleDisplayName="KnightBus", CFBundleIdentifier="io.knightbus.desktop", CFBundleExecutable="knightbus-desktop", CFBundlePackageType="APPL", CFBundleIconFile="KnightBus.icns", CFBundleVersion=NUMERIC_VERSION, CFBundleShortVersionString=NUMERIC_VERSION, LSMinimumSystemVersion=MACOS_MINIMUM, NSHighResolutionCapable=True)
        info.update(plistlib.loads((ROOT / "applications/knightbus-desktop/Info.plist").read_bytes()))
        info["CFBundleGetInfoString"] = f"KnightBus {build_version}"
        info["KnightBusBuildVersion"] = build_version
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        resources = contents / "Resources"
        resources.mkdir()
        shutil.copy2(ROOT / "applications/knightbus-desktop/icons/icon.icns", resources / "KnightBus.icns")
        # Finder/cloud folders can add metadata that codesign rejects. Clear it
        # only from this generated bundle; source files remain untouched.
        run("xattr", "-cr", str(output / "KnightBus.app"))
        # Local integrity signature only. Distribution requires Developer ID/notarization.
        sign(output / "KnightBus.app")
        for name in ("knightbus", "knightbusd", "knightbus-launcher"):
            sign(output / name)
    elif system == "Linux":
        shutil.copy2(release / "knightbus-desktop", output)
    else:
        shutil.copy2(release / "knightbus-desktop.exe", output / "knightbus-desktop.exe")
        for name in ("knightbus.exe", "knightbusd.exe", "knightbus-desktop.exe"):
            sign_windows(output / name)
        windows_driver.stage(output / "driver", target / "upstream-driver",
                             args.driver_package.absolute() if args.driver_package else None)
        for name in ("install-windows.ps1", "install-driver.ps1", "windows-installation.ps1", "uninstall-windows.ps1"):
            shutil.copy2(ROOT / "tools/install" / name, output)
    if args.notary_profile:
        archive = target / "KnightBus-notarization.zip"
        # Include the separately distributed CLI, daemon and launcher as well
        # as the app. Stapling the app alone does not cover those executables.
        run("ditto", "-c", "-k", "--keepParent", str(output), str(archive))
        run("xcrun", "notarytool", "submit", str(archive), "--keychain-profile", args.notary_profile, "--wait")
        run("xcrun", "stapler", "staple", str(output / "KnightBus.app"))
    guide = "docs/releases.md" if system == "Linux" else "tools/install/INSTALL.md"
    for source in ("LICENSE", guide, "docs/standalone.md", "docs/architecture.md"):
        shutil.copy2(ROOT / source, output)
    def checksums():
        records = []
        for file in sorted(output.rglob("*")):
            if file.is_file() and file.name != "SHA256SUMS":
                records.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.relative_to(output).as_posix()}")
        (output / "SHA256SUMS").write_text("\n".join(records) + "\n")
    checksums()
    if system == "Windows":
        signing = []
        if args.windows_certificate:
            # NSIS 3.08+ signs the generated uninstaller before embedding it.
            # Keep certificate/URL arguments out of the shell command template.
            for key, value in (("PYTHON", sys.executable), ("SCRIPT", str(ROOT / "tools/windows_sign.py"))):
                if any(c in value for c in '\"\'\r\n%$'):
                    raise ValueError("NSIS signing paths contain unsupported command-template characters")
                env["KNIGHTBUS_SIGN_" + key] = value
            env["KNIGHTBUS_SIGN_CERTIFICATE"] = args.windows_certificate
            env["KNIGHTBUS_SIGN_TIMESTAMP"] = args.timestamp_url
            signing.append("/DSIGNED")
        if args.release_version:
            signing.append("/DOFFICIAL_RELEASE")
        run("makensis", f"/DVERSION={NUMERIC_VERSION}", f"/DBUILD_VERSION={build_version}", f"/DPAYLOAD={output}", f"/DOUTPUT={output / 'KnightBus-Setup-x64.exe'}",
            f"/DICON={ROOT / 'applications/knightbus-desktop/icons/icon.ico'}", *signing, str(ROOT / "tools/install/setup.nsi"), env=env)
        sign_windows(output / "KnightBus-Setup-x64.exe")
        verify_driver(output / "driver")
        checksums()
    shutil.make_archive(str(output), "zip", output.parent, output.name)
    archive = Path(str(output) + ".zip")
    archive.with_suffix(".zip.sha256").write_text(
        f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    print(archive)

if __name__ == "__main__":
    main()
