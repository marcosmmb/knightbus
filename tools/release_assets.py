"""Stage native downloads and validate the complete cross-platform release."""
import hashlib
import json
import os
import shutil
import zipfile

import release
import linux_desktop

# The public filenames stay stable across versions. The Rust triple identifies
# the compiler and architecture that produced a package.
PLATFORMS = {
    "aarch64-apple-darwin": ("macos", "arm64"),
    "x86_64-apple-darwin": ("macos", "x64"),
    "x86_64-pc-windows-msvc": ("windows", "x64"),
    "x86_64-unknown-linux-gnu": ("linux", "x64"),
}
COMPONENTS = ("sdk", "service", "desktop")
INDEX = "release.json"
CHECKSUMS = "SHA256SUMS"


def signing_policy():
    def enabled(key):
        value = os.environ.get(key, "")
        if value not in ("", "enabled"):
            raise ValueError(f"{key} must be enabled or unset")
        return value == "enabled"

    return {"macos": "developer-id-notarized" if enabled("MACOS_SIGNING") else "adhoc",
            "windows": "authenticode" if enabled("WINDOWS_SIGNING") else "unsigned",
            "linux": "unsigned"}


def filename(target, component):
    system, arch = PLATFORMS[target]
    suffix = {"macos": "dmg", "windows": "exe", "linux": "deb"}[system] if component == "desktop" else "zip"
    return f"knightbus-{component}-{system}-{arch}.{suffix}"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(packages, target, identity=None, profile=None):
    """Keep tested SDK/service archives intact. Present the UI as a native installer."""
    destination = packages / "downloads"
    destination.mkdir()
    records = []
    for component in COMPONENTS:
        payload = packages / component
        metadata = json.loads((payload / INDEX).read_text())
        asset = destination / filename(target, component)
        if asset.suffix == ".zip":
            archive = packages / f"{component}.zip"
            if (packages / f"{archive.name}.sha256").read_text().strip() != f"{digest(archive)}  {archive.name}":
                raise ValueError(f"Archive checksum mismatch for {component}")
            shutil.copyfile(archive, asset)
        elif asset.suffix == ".deb":
            shutil.copyfile(payload / linux_desktop.INSTALLER, asset)
        elif asset.suffix == ".exe":
            shutil.copyfile(payload / "KnightBus-Desktop-Setup-x64.exe", asset)
        else:
            release.run("hdiutil", "create", "-volname", "KnightBus", "-srcfolder", str(payload),
                        "-format", "UDZO", str(asset))
            if identity:
                release.run("codesign", "--sign", identity, "--timestamp", str(asset))
                release.run("codesign", "--verify", "--strict", str(asset))
                release.notarize(asset, profile, asset)
            release.run("hdiutil", "verify", str(asset))
        records.append(dict(name=asset.name, sha256=digest(asset), package=metadata))
    release.json_write(destination / "packages.json", records)


def assemble(inputs, destination, repository, tag, commit, signing, official=True):
    """Reject mixed runs, unverified signing modes and missing or extra files."""
    destination.mkdir()
    assets = []
    compatibility = release.compatibility()
    for target, (system, arch) in PLATFORMS.items():
        directory = inputs / f"knightbus-{target}"
        records = json.loads((directory / "packages.json").read_text())
        expected = {filename(target, c): c for c in COMPONENTS}
        if (sorted(r["name"] for r in records) != sorted(expected)
                or {p.name for p in directory.iterdir()} != set(expected) | {"packages.json"}):
            raise ValueError(f"Unexpected asset list for {target}")
        for record in records:
            name = record["name"]
            component = expected[name]
            metadata = record["package"]
            required = dict(component=component, target=target, version=tag, source_commit=commit,
                            official=official, compatibility=compatibility, signing=signing[system],
                            bundled_drivers=[])
            if official:
                required["source_dirty"] = False
            if any(metadata.get(key) != value for key, value in required.items()):
                raise ValueError(f"Unexpected build metadata for {name}")
            path = directory / name
            if path.is_symlink() or digest(path) != record["sha256"]:
                raise ValueError(f"Invalid digest for {name}")
            if path.suffix == ".zip":
                with zipfile.ZipFile(path) as archive:
                    if json.loads(archive.read(INDEX)) != metadata or archive.testzip():
                        raise ValueError(f"Invalid archive for {name}")
            shutil.copyfile(path, destination / name)
            assets.append(dict(name=name, component=component, os=system, architecture=arch,
                               target=target, signing=metadata["signing"], sha256=record["sha256"],
                               runtime_baseline=metadata["runtime_baseline"], size=path.stat().st_size,
                               url=f"https://github.com/{repository}/releases/download/{tag}/{name}"))
    release.json_write(destination / INDEX, dict(schema=1, version=tag, source_commit=commit,
                                                compatibility=compatibility, assets=assets))
    release.checksums(destination)
    return assets
