#!/usr/bin/env python3
"""Build independent SDK, headless service, and optional desktop distributions.

No drivers are downloaded or installed. Official artifacts require a clean tagged
checkout. Unsigned versioned builds require explicit opt-in. Nothing is uploaded by this command.
"""
import argparse
import ctypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

import package
from release_arch import check_architecture
from release_inventory import inventory, json_write

ROOT = package.ROOT
VERSION = package.VERSION
TARGETS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "aarch64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Windows", "amd64"): "x86_64-pc-windows-msvc",
    ("Windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
}
ZIP_MIN_EPOCH = 315532800  # ZIP timestamps begin in 1980.
FILE_MODE = 0o644
EXECUTABLE_MODE = 0o755
WINDOWS_LIBRARIES = ("knightbus.dll", "knightbus.dll.lib", "knightbus.lib")
BUILD_COMMIT_LENGTH = 7  # Matches knightbus-core's product build stamp.


def run(*command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def output(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def compatibility():
    header = (ROOT / "crates/knightbus-ffi/include/knightbus.h").read_text()
    values = {}
    for key in ("ABI", "JSON", "ACTIVITY", "CONTROL"):
        values[key.lower()] = int(re.search(rf"^#define KB_{key}_VERSION (\d+)u$", header, re.M)[1])
    for file, name, expected in (
        ("crates/knightbus-ffi/src/abi.rs", "ABI_VERSION", values["abi"]),
        ("crates/knightbus-core/src/control.rs", "CONTROL_VERSION", values["control"]),
    ):
        actual = int(re.search(rf"pub const {name}: u\d+ = (\d+);", (ROOT / file).read_text())[1])
        if actual != expected:
            raise ValueError(f"Header and implementation disagree: {name}")
    return dict(c_abi=values["abi"], json_api=values["json"], activity_api=values["activity"],
                ipc_schema=values["control"], usbip="1.1.1", daemon_sdk="exact IPC schema match")


def sdk_version(library):
    dll = ctypes.CDLL(str(library.resolve()))
    dll.kb_version.restype = ctypes.c_char_p
    dll.kb_abi_version.restype = ctypes.c_uint32
    dll.kb_control_version.restype = ctypes.c_uint16
    dll.kb_json_version.restype = ctypes.c_uint32
    dll.kb_activity_version.restype = ctypes.c_uint32
    versions = compatibility()
    actual = (dll.kb_abi_version(), dll.kb_control_version(), dll.kb_json_version(), dll.kb_activity_version())
    expected = (versions["c_abi"], versions["ipc_schema"], versions["json_api"], versions["activity_api"])
    if actual != expected:
        raise ValueError("Built SDK has incompatible headers")
    return dll.kb_version().decode("utf-8")


def verify_build_version(version, commit, official):
    """Do not attribute a stale --skip-build artifact to the current checkout."""
    expected = "v" + VERSION if official else "v" + VERSION + "-" + commit[:BUILD_COMMIT_LENGTH]
    if version != expected:
        raise ValueError("Built product does not match this source commit; rebuild before packaging")


def normalized_archive(directory, archive, epoch):
    stamp = datetime.datetime.fromtimestamp(max(epoch, ZIP_MIN_EPOCH), datetime.timezone.utc).timetuple()[:6]
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as result:
        for path in sorted(directory.rglob("*")):
            if path.is_symlink():
                raise ValueError("Release archives must not contain symbolic links")
            if path.is_file():
                info = zipfile.ZipInfo(path.relative_to(directory).as_posix(), stamp)
                info.create_system = 3
                # Windows does not expose POSIX executable bits. Preserve PE
                # executables' intended mode when the archive is unpacked on Unix.
                executable = path.stat().st_mode & stat.S_IXUSR or path.suffix.lower() == ".exe"
                mode = EXECUTABLE_MODE if executable else FILE_MODE
                info.external_attr = (stat.S_IFREG | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                result.writestr(info, path.read_bytes())


def checksums(directory):
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(directory).as_posix()}"
             for p in sorted(directory.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"]
    (directory / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def validate(args, system, target):
    if args.component == "desktop" and system == "Linux":
        raise ValueError("Linux desktop distribution is not validated; use SDK or service")
    if args.output.exists() or Path(str(args.output) + ".zip").exists():
        raise ValueError("Output exists; use a new versioned output path")
    if bool(args.sign) != bool(args.team_id):
        raise ValueError("Apple signing requires --sign and --team-id together")
    if args.team_id and not re.fullmatch(r"[A-Z0-9]{10}", args.team_id):
        raise ValueError("Invalid Apple Team ID")
    if (args.sign or args.notary_profile) and system != "Darwin":
        raise ValueError("Apple signing requires a Mac")
    if args.notary_profile and not args.sign:
        raise ValueError("Notarization requires Developer ID signing")
    if args.sign and args.skip_build:
        raise ValueError("Apple publisher signing must rebuild to pin the Team ID")
    if args.windows_certificate:
        if system != "Windows" or not re.fullmatch(r"[0-9a-fA-F]{40}", args.windows_certificate):
            raise ValueError("Windows signing requires a certificate thumbprint on Windows")
        if not args.timestamp_url or not args.timestamp_url.startswith("https://"):
            raise ValueError("Windows signing requires an HTTPS timestamp URL")
    elif args.timestamp_url:
        raise ValueError("Timestamp URL requires a Windows signing certificate")
    if args.allow_unsigned and not args.release_version:
        raise ValueError("--allow-unsigned applies only to versioned builds")
    if args.release_version:
        if args.skip_build:
            raise ValueError("Official packages must rebuild from their tagged source")
        if args.allow_unsigned and (args.sign or args.windows_certificate):
            raise ValueError("Choose publisher signing or --allow-unsigned")
        if system == "Darwin" and not args.allow_unsigned and not (args.sign and args.notary_profile):
            raise ValueError("Official Mac packages require Developer ID and notarization")
        if system == "Windows" and not args.allow_unsigned and not args.windows_certificate:
            raise ValueError("Official Windows packages require publisher signing")
        if output("git", "status", "--porcelain", "--untracked-files=normal"):
            raise ValueError("Official builds require a clean checkout")
        if output("git", "rev-parse", f"refs/tags/v{VERSION}^{{commit}}") != output("git", "rev-parse", "HEAD"):
            raise ValueError("Official builds require the matching immutable version tag")
    compiler = output("rustc", "-vV")
    if f"host: {target}" not in compiler:
        raise ValueError("Use a native compiler matching the package architecture")
    return compiler


def build(args, system, environment):
    if args.skip_build:
        return
    if args.component == "desktop":
        run("cargo", "build", "--release", "--locked", "--manifest-path",
            "applications/knightbus-desktop/Cargo.toml", env=environment)
    else:
        packages = ["knightbus-ffi"] if args.component == "sdk" else ["knightbus", "knightbusd"]
        run("cargo", "build", "--release", "--locked", *[arg for p in packages for arg in ("-p", p)],
            "--features", "knightbus-sdk/mdns", env=environment)
    if args.component == "service" and system == "Darwin":
        run("clang", "-Wall", "-Wextra", "-Werror", "-O2", f"-mmacosx-version-min={package.MACOS_MINIMUM}",
            "applications/knightbusd/src/launcher.c", "-lbsm", "-o",
            str(args.target_dir / "release/knightbus-launcher"))


def stage(args, system, directory, target):
    release = args.target_dir / "release"
    suffix = ".exe" if system == "Windows" else ""
    executables = []
    if args.component == "sdk":
        names = WINDOWS_LIBRARIES if system == "Windows" else (
            "libknightbus.dylib" if system == "Darwin" else "libknightbus.so", "libknightbus.a")
        (directory / "lib").mkdir()
        for name in names:
            shutil.copyfile(release / name, directory / "lib" / name)
            check_architecture(directory / "lib" / name, target)
        shutil.copytree(ROOT / "crates/knightbus-ffi/include", directory / "include")
        shutil.copytree(ROOT / "crates/knightbus-ffi/examples", directory / "examples")
        version = sdk_version(release / names[0])
        if system == "Linux":
            # Keep an extracted SDK relocatable, including under a packaging prefix.
            pkgconfig = directory / "lib/pkgconfig"
            pkgconfig.mkdir()
            (pkgconfig / "knightbus.pc").write_text(
                "prefix=${pcfiledir}/../..\n"
                "libdir=${prefix}/lib\n"
                "includedir=${prefix}/include\n\n"
                "Name: KnightBus\n"
                "Description: KnightBus USB forwarding SDK\n"
                f"Version: {version.removeprefix('v')}\n"
                "Libs: -L${libdir} -lknightbus\n"
                "Cflags: -I${includedir}\n",
                encoding="utf-8",
            )
        if system == "Darwin":
            # Applications must find their bundled SDK through their own rpath.
            run("install_name_tool", "-id", "@rpath/libknightbus.dylib", str(directory / "lib" / names[0]))
        executables.append(directory / "lib" / names[0])
    elif args.component == "service":
        version = package.product_version(release / ("knightbus" + suffix))
        if package.product_version(release / ("knightbusd" + suffix)) != version:
            raise ValueError("CLI and daemon build versions differ")
        for name in ("knightbus", "knightbusd"):
            shutil.copy2(release / (name + suffix), directory)
            executables.append(directory / (name + suffix))
        if system == "Darwin":
            shutil.copy2(release / "knightbus-launcher", directory)
            executables.append(directory / "knightbus-launcher")
        elif system == "Windows":
            for name in ("install-windows.ps1", "uninstall-windows.ps1", "windows-installation.ps1"):
                shutil.copyfile(ROOT / "tools/install" / name, directory / name)
        else:
            shutil.copyfile(ROOT / "tools/install/knightbus.service", directory / "knightbus.service")
    else:
        version = package.product_version(release / ("knightbus-desktop" + suffix))
        if system == "Darwin":
            contents = directory / "KnightBus.app/Contents"
            (contents / "MacOS").mkdir(parents=True)
            (contents / "Resources").mkdir()
            shutil.copy2(release / "knightbus-desktop", contents / "MacOS")
            shutil.copyfile(ROOT / "applications/knightbus-desktop/icons/icon.icns", contents / "Resources/KnightBus.icns")
            info = dict(CFBundleName="KnightBus", CFBundleDisplayName="KnightBus", CFBundleIdentifier="io.knightbus.desktop",
                        CFBundleExecutable="knightbus-desktop", CFBundlePackageType="APPL", CFBundleIconFile="KnightBus.icns",
                        CFBundleVersion=package.NUMERIC_VERSION, CFBundleShortVersionString=package.NUMERIC_VERSION,
                        LSMinimumSystemVersion=package.MACOS_MINIMUM, NSHighResolutionCapable=True)
            info.update(plistlib.loads((ROOT / "applications/knightbus-desktop/Info.plist").read_bytes()))
            info["KnightBusBuildVersion"] = version
            (contents / "Info.plist").write_bytes(plistlib.dumps(info))
            executables.append(directory / "KnightBus.app")
        else:
            shutil.copy2(release / "knightbus-desktop.exe", directory)
            executables.append(directory / "knightbus-desktop.exe")
    # Inspect each native application before signing or embedding it in NSIS.
    # The installer bootstrap itself runs under WOW64 on x64 Windows.
    if args.component != "sdk":
        for path in executables:
            binary = path / "Contents/MacOS/knightbus-desktop" if path.is_dir() else path
            check_architecture(binary, target)
    for name in ("LICENSE", "docs/releases.md", "docs/standalone.md", "docs/architecture.md", "docs/control-api.md"):
        shutil.copyfile(ROOT / name, directory / Path(name).name)
    (directory / "INSTALL.md").write_text(
        f"# KnightBus {args.component}\n\nSee releases.md for setup and removal. "
        "Install native drivers separately. The desktop requires a compatible service.\n"
    )
    if not re.fullmatch(r"v" + re.escape(VERSION) + r"(?:-[0-9a-f]{7}|-unknown)?", version):
        raise ValueError("Built product and workspace version differ")
    if (version == "v" + VERSION) != args.release_version:
        raise ValueError("Build stamp does not match the requested release policy")
    (directory / "BUILD_VERSION").write_text(version + "\n")
    return version, executables


def sign(args, system, paths):
    for path in paths:
        if system == "Darwin":
            options = ["--options", "runtime", "--timestamp"] if args.sign else []
            run("codesign", "--force", "--sign", args.sign or "-", *options,
                *package.helper_identifier(path.name), str(path))
            run("codesign", "--verify", "--strict", "--all-architectures", str(path))
        elif system == "Windows" and args.windows_certificate:
            package.windows_sign.sign(path, args.windows_certificate, args.timestamp_url, command=run)


def notarize(path, profile, staple=None):
    report = output("xcrun", "notarytool", "submit", str(path), "--keychain-profile", profile,
                    "--wait", "--output-format", "json")
    if json.loads(report)["status"] != "Accepted":
        raise ValueError(f"Apple did not accept {path.name}")
    if staple:
        run("xcrun", "stapler", "staple", str(staple))
        run("xcrun", "stapler", "validate", str(staple))


def desktop_installer(args, directory, version, environment):
    """Per-user UI installer; owns no shared service, task or driver."""
    compiler = shutil.which("makensis") or r"C:\Program Files (x86)\NSIS\makensis.exe"
    installer = directory.parent / "KnightBus-Desktop-Setup-x64.exe"
    flags = []
    if args.windows_certificate:
        for key, value in (("PYTHON", os.sys.executable), ("SCRIPT", str(ROOT / "tools/windows_sign.py"))):
            if any(c in value for c in '\"\'\r\n%$'):
                raise ValueError("Unsafe NSIS signing command path")
            environment["KNIGHTBUS_SIGN_" + key] = value
        environment["KNIGHTBUS_SIGN_CERTIFICATE"] = args.windows_certificate
        environment["KNIGHTBUS_SIGN_TIMESTAMP"] = args.timestamp_url
        flags.append("/DSIGNED")
    # Output stays outside the input tree, so File /r cannot embed itself.
    run(compiler, f"/DBUILD_VERSION={version}", f"/DPAYLOAD={directory}", f"/DOUTPUT={installer}",
        *flags, str(ROOT / "tools/install/desktop.nsi"), env=environment)
    sign(args, "Windows", [installer])
    shutil.copyfile(installer, directory / installer.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, choices=("sdk", "service", "desktop"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--skip-build", action="store_true", help="Development only; verify built binary versions")
    parser.add_argument("--release-version", action="store_true")
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument("--sign")
    parser.add_argument("--team-id")
    parser.add_argument("--notary-profile")
    parser.add_argument("--windows-certificate")
    parser.add_argument("--timestamp-url")
    args = parser.parse_args()
    args.output, args.target_dir = args.output.resolve(), args.target_dir.resolve()
    system = platform.system()
    target = TARGETS.get((system, platform.machine().lower()))
    if not target:
        parser.error("Unsupported native packaging target")
    compiler = validate(args, system, target)
    commit = output("git", "rev-parse", "HEAD")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", output("git", "show", "-s", "--format=%ct", "HEAD")))
    env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir), KNIGHTBUS_RELEASE="1" if args.release_version else "0")
    env.pop("KNIGHTBUS_TEAM_ID", None)
    env.pop("KNIGHTBUS_GIT_COMMIT", None)
    if args.team_id:
        env["KNIGHTBUS_TEAM_ID"] = args.team_id
    if system == "Darwin":
        env["MACOSX_DEPLOYMENT_TARGET"] = package.MACOS_MINIMUM
        # Rust 1.88's debug-info stripper can misalign Mach-O string tables on
        # current Apple loaders (rust-lang/rust#157750), including proc macros.
        env["CARGO_PROFILE_RELEASE_STRIP"] = "none"
        env["CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP"] = "none"
    build(args, system, env)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".knightbus-release-", dir=args.output.parent) as temporary:
        directory = Path(temporary) / "payload"
        directory.mkdir()
        version, paths = stage(args, system, directory, target)
        verify_build_version(version, commit, args.release_version)
        desktop = args.component == "desktop"
        manifest = "applications/knightbus-desktop/Cargo.toml" if desktop else "Cargo.toml"
        roots = ["knightbus-desktop"] if desktop else ["knightbus-ffi"] if args.component == "sdk" else ["knightbus", "knightbusd"]
        inventory(directory, manifest, target, roots, commit, epoch, () if desktop else ("knightbus-sdk/mdns",))
        metadata = dict(schema=1, component=args.component, version=version, target=target, source_commit=commit,
                        source_dirty=bool(output("git", "status", "--porcelain", "--untracked-files=normal")),
                        compatibility=compatibility(), compiler=compiler,
                        cargo_lock_sha256=hashlib.sha256((ROOT / manifest).with_name("Cargo.lock").read_bytes()).hexdigest(),
                        signing="developer-id-notarized" if args.notary_profile else "developer-id" if args.sign else
                        "authenticode" if args.windows_certificate else "adhoc" if system == "Darwin" else "unsigned",
                        official=args.release_version, bundled_drivers=[],
                        runtime_baseline=platform.libc_ver() if system == "Linux" else package.MACOS_MINIMUM if system == "Darwin" else "Windows 11 x64",
                        inventory_scope="Cargo normal and build dependency closure, filtered by target")
        json_write(directory / "release.json", metadata)
        sign(args, system, paths)
        if system == "Windows" and desktop:
            desktop_installer(args, directory, version, env)
        if args.notary_profile:
            notary_archive = Path(temporary) / "notary.zip"
            run("ditto", "-c", "-k", "--keepParent", str(directory), str(notary_archive))
            notarize(notary_archive, args.notary_profile, directory / "KnightBus.app" if desktop else None)
        checksums(directory)
        archive = Path(temporary) / "package.zip"
        normalized_archive(directory, archive, epoch)
        destination = Path(str(args.output) + ".zip")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        directory.rename(args.output)
        archive.rename(destination)
        Path(str(destination) + ".sha256").write_text(f"{digest}  {destination.name}\n")
    print(destination)


if __name__ == "__main__":
    main()
