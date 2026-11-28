"""Package completeness, pinned dependencies and Windows signature verification."""
import hashlib
import importlib.util
import io
import os
import platform
import subprocess
import plistlib
import re
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("package", ROOT / "tools/package.py")
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)
driver = package.windows_driver
# Follow the workspace version; the commit is a fixed test fixture.
TEST_BUILD_VERSION = f"v{package.VERSION}-512514d"

class PackageTests(unittest.TestCase):
    def setUp(self):
        # These fixtures use byte placeholders, not runnable native binaries.
        patcher = patch.object(package, "product_version", return_value=TEST_BUILD_VERSION)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_notarization_submits_all_shipped_macos_executables(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "build"
            release = target / "release"
            release.mkdir(parents=True)
            names = ("knightbus", "knightbusd", "knightbus-desktop", "knightbus-launcher")
            for name in names:
                (release / name).write_bytes(name.encode())
            output = root / "package"
            args = ["package.py", "--output", str(output), "--target-dir", str(target),
                    "--sign", "Developer ID Application: Fixture", "--team-id", "AAAAAAAAAA",
                    "--notary-profile", "fixture"]
            submitted = []
            def run(*command, **kwargs):
                if command[0] == "ditto":
                    source, archive = Path(command[-2]), Path(command[-1])
                    with zipfile.ZipFile(archive, "w") as package_file:
                        for path in source.rglob("*"):
                            if path.is_file():
                                package_file.write(path, path.relative_to(source.parent))
                if command[:3] == ("xcrun", "notarytool", "submit"):
                    with zipfile.ZipFile(command[3]) as package_file:
                        submitted.extend(package_file.namelist())
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Darwin"), patch.object(package, "run", side_effect=run):
                package.main()
            for name in ("knightbus", "knightbusd", "knightbus-launcher"):
                self.assertIn(f"package/{name}", submitted)
            self.assertIn("package/KnightBus.app/Contents/MacOS/knightbus-desktop", submitted)

    def test_mac_app_contains_the_companion_and_icon(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "build"
            release = target / "release"
            release.mkdir(parents=True)
            for name in ("knightbus", "knightbusd", "knightbus-desktop", "knightbus-launcher"):
                (release / name).write_bytes(name.encode())
            output = root / "package.review"
            args = ["package.py", "--skip-build", "--output", str(output), "--target-dir", str(target)]
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Darwin"), patch.object(package, "run"):
                package.main()
            archive = Path(str(output) + ".zip")
            self.assertEqual(archive.with_suffix(".zip.sha256").read_text(),
                             f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            contents = output / "KnightBus.app" / "Contents"
            self.assertEqual((output / "BUILD_VERSION").read_text(), TEST_BUILD_VERSION + "\n")
            self.assertEqual((contents / "MacOS" / "knightbusd").read_bytes(), b"knightbusd")
            self.assertEqual((contents / "MacOS" / "knightbus").read_bytes(), b"knightbus")
            self.assertEqual((contents / "MacOS" / "knightbus-launcher").read_bytes(), b"knightbus-launcher")
            self.assertEqual((output / "knightbus-launcher").read_bytes(), b"knightbus-launcher")
            info = plistlib.loads((contents / "Info.plist").read_bytes())
            self.assertEqual(info["KnightBusBuildVersion"], TEST_BUILD_VERSION)
            self.assertIn("NSRemovableVolumesUsageDescription", info)
            self.assertTrue((contents / "Resources" / info["CFBundleIconFile"]).is_file())

    def test_pairing_firewall_matches_the_protocol_port(self):
        rust = (ROOT / "crates/knightbus-core/src/host.rs").read_text()
        installer = (ROOT / "tools/install/install-windows.ps1").read_text()
        self.assertEqual(re.search(r"PAIRING_PORT: u16 = (\d+)", rust)[1],
                         re.search(r"\$pairingPort=(\d+)", installer)[1])

    def test_privileged_launcher_and_installer_agree_on_fixed_paths(self):
        paths = dict(re.findall(r'^pub const (\w+): &str = "([^"]+)";',
                               (ROOT / "crates/knightbus-sdk/src/macos.rs").read_text(), re.MULTILINE))
        launcher = dict(re.findall(r'^#define (\w+) "([^"]+)"',
                                  (ROOT / "applications/knightbusd/src/launcher.c").read_text(), re.MULTILINE))
        for native, shared in (("DAEMON_PATH", "DAEMON_FILE"), ("OWNER_PATH", "OWNER_FILE"),
                               ("STATE_PATH", "IDENTITY_DIR"), ("LOG_PATH", "LOG_FILE"),
                               ("ENDPOINT_PATH", "CONTROL_ENDPOINT")):
            self.assertEqual(launcher[native], paths[shared], native)

    @unittest.skipUnless(platform.system() == "Darwin", "macOS launcher")
    def test_launcher_rejects_unprivileged_execution_and_extra_arguments(self):
        no_permission, usage_error = 77, 64  # sysexits.h
        with tempfile.TemporaryDirectory() as temporary:
            launcher = str(Path(temporary) / "knightbus-launcher")
            subprocess.run(["clang", "-Wall", "-Wextra", "-Werror", f"-mmacosx-version-min={package.MACOS_MINIMUM}",
                            str(ROOT / "applications/knightbusd/src/launcher.c"),
                            "-lbsm", "-o", launcher], check=True)
            for arguments in (["--unknown"], ["--check", "extra"]):
                self.assertEqual(subprocess.run([launcher, *arguments]).returncode, usage_error)
            if os.geteuid() != 0:
                for arguments in ([], ["--check"]):
                    self.assertEqual(subprocess.run([launcher, *arguments]).returncode, no_permission)

    def test_pinned_files_and_source_are_required_before_signature_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            with self.assertRaises(ValueError): driver.verify(source)
            for name in (*driver.DRIVER_HASHES, driver.SOURCE_NAME, "COPYING", "NOTICE.txt"):
                (source / name).write_bytes(name.encode())
            hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in driver.DRIVER_HASHES}
            source_hash = hashlib.sha256(driver.SOURCE_NAME.encode()).hexdigest()
            with patch.object(driver, "DRIVER_HASHES", hashes), patch.object(driver, "SOURCE_SHA256", source_hash):
                from unittest.mock import Mock
                command = Mock()
                driver.verify(source, command)
                self.assertEqual(command.call_count, len(("cat", "inf", "sys")) * len(driver.DRIVER_PACKAGES))
                self.assertTrue(all("/kp" in call.args[0] for call in command.call_args_list))
                with self.assertRaises(RuntimeError): driver.verify(source, Mock(side_effect=RuntimeError("untrusted")))
                (source / "usbip2_ude.sys").write_bytes(b"modified")
                with self.assertRaises(ValueError): driver.verify(source, command)

    def test_preparation_excludes_upstream_executables_and_test_certificates(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / "cache"
            cache.mkdir()
            archive = cache / driver.ARCHIVE_NAME
            archive.write_bytes(b"fixture installer")
            source = cache / driver.SOURCE_NAME
            with tarfile.open(source, "w:gz") as source_file:
                member = tarfile.TarInfo(f"usbip-win2-{driver.COMMIT}/LICENSE.txt")
                contents = b"fixture license"
                member.size = len(contents)
                source_file.addfile(member, io.BytesIO(contents))
            destination = root / "driver"
            unpacker = cache / "innounp-2.zip"
            with zipfile.ZipFile(unpacker, "w") as package_file:
                package_file.writestr("innounp.exe", b"fixture unpacker")
            hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in driver.DRIVER_HASHES}
            def unpack(command, **kwargs):
                self.assertEqual(Path(command[0]).name, "innounp.exe")
                self.assertIn(str(archive.resolve()), command)
                extracted = Path(next(arg.removeprefix("-d") for arg in command if arg.startswith("-d"))) / "{tmp}"
                extracted.mkdir(parents=True)
                for name in (*driver.DRIVER_HASHES, "usbip.exe", "usbip_test.pfx", "usbip_stub.sys"):
                    (extracted / name).write_bytes(name.encode())
            with (patch.object(driver.subprocess, "run", side_effect=unpack),
                  patch.object(driver, "DRIVER_HASHES", hashes),
                  patch.object(driver, "UNPACKER_SHA256", hashlib.sha256(unpacker.read_bytes()).hexdigest()),
                  patch.object(driver, "ARCHIVE_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()),
                  patch.object(driver, "SOURCE_SHA256", hashlib.sha256(source.read_bytes()).hexdigest()),
                  patch.object(driver, "verify")):
                driver.prepare(destination, cache)
            self.assertEqual({p.name for p in destination.iterdir()}, {*driver.DRIVER_HASHES, driver.SOURCE_NAME, "COPYING", "NOTICE.txt"})

    def test_windows_package_requires_driver_and_builds_installer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "build"
            release = target / "release"
            release.mkdir(parents=True)
            names = ("knightbus.exe", "knightbusd.exe", "knightbus-desktop.exe")
            for name in names: (release / name).write_bytes(name.encode())
            output = root / "package"
            args = ["package.py", "--skip-build", "--output", str(output), "--target-dir", str(target)]
            args += ["--windows-certificate", "A" * 40, "--timestamp-url", "https://timestamp.example.test"]
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Windows"), patch.object(package.platform, "machine", return_value="AMD64"), patch.object(driver, "prepare") as prepare, patch.object(package, "run") as command:
                package.main()
                prepare.assert_called_once()
                self.assertTrue(any(call.args[0] == "makensis" for call in command.call_args_list))
                signed = [call.args[-1] for call in command.call_args_list if call.args[:2] == ("signtool", "sign")]
                self.assertEqual([Path(path).name for path in signed], [*names, "KnightBus-Setup-x64.exe"])

            self.assertEqual(len({p.name.casefold() for p in output.glob("*.exe")}), len(names))
            self.assertTrue((output / "install-driver.ps1").is_file())
            self.assertTrue((output / "windows-installation.ps1").is_file())
            self.assertFalse((output / "DRIVER-NOT-INCLUDED.txt").exists())
            self.assertTrue(output.with_suffix(".zip").is_file())
            args[args.index(str(output))] = str(root / "failed")
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Windows"), patch.object(package.platform, "machine", return_value="AMD64"), patch.object(driver, "prepare", side_effect=ValueError("driver unavailable")), patch.object(package, "run"):
                with self.assertRaises(ValueError): package.main()
            self.assertFalse((root / "failed.zip").exists())

if __name__ == "__main__": unittest.main()
