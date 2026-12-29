"""Build a Linux desktop-only Debian package from the verified native payload."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

NAME = "knightbus-desktop"
INSTALLER = f"{NAME}-amd64.deb"
ROOT = Path(__file__).resolve().parents[1]
EXECUTABLE = 0o755


def debian_version(version):
    # Debian sorts '~' below the corresponding final release.
    return version.removeprefix("v").replace("-", "~")


def build(payload, version, epoch):
    with tempfile.TemporaryDirectory(dir=payload.parent) as temporary:
        work = Path(temporary)
        package = work / "package"
        binary = package / "usr/bin" / NAME
        entry = package / "usr/share/applications/io.knightbus.desktop"
        icon = package / "usr/share/icons/hicolor/256x256/apps/io.knightbus.png"
        docs = package / "usr/share/doc" / NAME
        control = package / "DEBIAN/control"
        for directory in (binary.parent, entry.parent, icon.parent, docs, control.parent):
            directory.mkdir(parents=True)
        shutil.copyfile(payload / NAME, binary)
        binary.chmod(EXECUTABLE)
        shutil.copyfile(ROOT / "tools/install/io.knightbus.desktop", entry)
        shutil.copyfile(ROOT / "applications/knightbus-desktop/icons/icon.png", icon)
        for item in payload.iterdir():
            if item.name == NAME:
                continue
            if item.is_dir():
                shutil.copytree(item, docs / item.name)
            else:
                shutil.copyfile(item, docs / item.name)
        shutil.copyfile(payload / "LICENSE", docs / "copyright")
        # Resolve dependencies against the target distribution, including t64
        # package names and the minimum versions of linked GTK/WebKit symbols.
        (work / "debian").mkdir()
        (work / "debian/control").touch()
        required = subprocess.check_output(
            ["dpkg-shlibdeps", "-O", "-e" + str(binary)], cwd=work, text=True
        ).strip()
        prefix = "shlibs:Depends="
        if not required.startswith(prefix) or "\n" in required or "libwebkit2gtk-4.1" not in required:
            raise ValueError(f"Missing Linux desktop dependencies: {required}")
        control.write_text(
            f"Package: {NAME}\nVersion: {debian_version(version)}\n"
            "Section: utils\nPriority: optional\nArchitecture: amd64\n"
            "Maintainer: KnightBus contributors <marcosmmb@users.noreply.github.com>\n"
            f"Depends: {required.removeprefix(prefix)}\n"
            "Description: Manage USB sharing through KnightBus\n"
            " Connect to the separately installed KnightBus service to pair computers,\n"
            " share USB devices and manage remote connections.\n",
            encoding="utf-8",
        )
        subprocess.run(["desktop-file-validate", entry], check=True)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", package, payload / INSTALLER],
                       check=True, env=dict(os.environ, SOURCE_DATE_EPOCH=str(epoch)))
