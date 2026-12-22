"""Package completeness, pinned dependencies and Windows signature verification."""
import hashlib
import importlib.util
import io
import os
import platform
import subprocess
import plistlib
import re
import shutil
import sys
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

    def test_official_release_requires_platform_signing_before_build(self):
        for system in ("Darwin", "Windows"):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                args = ["package.py", "--release-version", "--output", temporary + "/package",
                        "--target-dir", temporary + "/build"]
                with (patch("sys.argv", args), patch.object(package.platform, "system", return_value=system),
                      patch.object(package.platform, "machine", return_value="AMD64"),
                      patch.object(package, "run") as run, patch("sys.stderr", io.StringIO())):
                    with self.assertRaises(SystemExit): package.main()
                    run.assert_not_called()
                self.assertFalse(Path(temporary, "package").exists())

    def test_skip_build_rejects_wrong_or_mixed_stamps_before_publication(self):
        official = "v" + package.VERSION
        for versions, release in [([official], False), ([TEST_BUILD_VERSION], True),
                                  ([TEST_BUILD_VERSION, official], False)]:
            with self.subTest(versions=versions, release=release), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary, "package")
                args = ["package.py", "--skip-build", "--output", str(output), "--target-dir", temporary + "/build",
                        "--windows-certificate", "A" * 40, "--timestamp-url", "https://timestamp.example.test"]
                if release: args.append("--release-version")
                with (patch("sys.argv", args), patch.object(package.platform, "system", return_value="Windows"),
                      patch.object(package.platform, "machine", return_value="AMD64"),
                      patch.object(package, "product_version", side_effect=versions), patch.object(package, "run") as run):
                    with self.assertRaises(ValueError): package.main()
                    run.assert_not_called()
                self.assertFalse(output.exists())

    def test_windows_signing_verifies_and_propagates_failure(self):
        from unittest.mock import Mock
        command = Mock()
        package.windows_sign.sign("uninstall.exe", "A" * 40, "https://timestamp.example.test", command)
        self.assertEqual(command.call_args_list[-1].args, ("signtool", "verify", "/pa", "/all", "uninstall.exe"))
        command = Mock(side_effect=[None, subprocess.CalledProcessError(1, "signtool")])
        with self.assertRaises(subprocess.CalledProcessError):
            package.windows_sign.sign("uninstall.exe", "A" * 40, "https://timestamp.example.test", command)

    @unittest.skipUnless(platform.system() == "Windows", "native NSIS compiler")
    def test_nsis_runs_uninstaller_signer_and_rejects_failure(self):
        compiler = shutil.which("makensis") or r"C:\Program Files (x86)\NSIS\makensis.exe"
        if not Path(compiler).is_file(): self.skipTest("NSIS is not installed")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.mkdir()
            (payload / "LICENSE").write_text("Fixture license")
            signer = root / "sign fixture.py"
            marker = root / "invoked"
            signer.write_text("import os, pathlib, sys\n"
                              "assert pathlib.Path(sys.argv[1]).read_bytes()[:2] == b'MZ'\n"
                              "pathlib.Path(os.environ['SIGN_MARKER']).write_text('called')\n"
                              "sys.exit(int(os.environ['SIGN_RESULT']))\n")
            env = dict(os.environ, KNIGHTBUS_SIGN_PYTHON=sys.executable,
                       KNIGHTBUS_SIGN_SCRIPT=str(signer), SIGN_MARKER=str(marker))
            for result in (0, 1):
                marker.unlink(missing_ok=True)
                output = root / f"setup-{result}.exe"
                command = [compiler, "/V2", "/DSIGNED", "/DOFFICIAL_RELEASE",
                           f"/DVERSION={package.NUMERIC_VERSION}", f"/DPAYLOAD={payload}", f"/DOUTPUT={output}",
                           f"/DICON={ROOT / 'applications/knightbus-desktop/icons/icon.ico'}",
                           str(ROOT / "tools/install/setup.nsi")]
                completed = subprocess.run(command, env=dict(env, SIGN_RESULT=str(result)), capture_output=True, text=True)
                self.assertTrue(marker.exists(), completed.stdout + completed.stderr)
                self.assertEqual(completed.returncode == 0, result == 0, completed.stdout + completed.stderr)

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
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Darwin"), patch.object(package, "run") as command:
                package.main()
                for name in ("knightbusd", "knightbus-launcher"):
                    calls = [call.args for call in command.call_args_list
                             if call.args[:2] == ("codesign", "--force") and Path(call.args[-1]).name == name]
                    self.assertEqual(len(calls), 2)  # standalone and bundled helper
                    for call in calls:
                        index = call.index("--identifier")
                        self.assertEqual(list(call[index:index + 2]), package.helper_identifier(name))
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
                               ("ENDPOINT_PATH", "CONTROL_ENDPOINT"), ("LOG_DIRECTORY", "STATE_DIR")):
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

    @unittest.skipUnless(platform.system() == "Darwin", "macOS launcher")
    def test_launcher_log_retains_recent_output_without_a_process_file_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "launcher-log-test"
            logs = root / "logs"
            logs.mkdir(mode=0o700)
            subprocess.run(["clang", "-Wall", "-Wextra", "-Werror",
                            str(ROOT / "applications/knightbusd/tests/launcher_log.c"),
                            "-o", str(executable)], check=True)
            subprocess.run([str(executable), str(logs)], check=True, timeout=10)

    def test_pinned_files_and_source_are_required_before_signature_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            with self.assertRaises(ValueError): driver.verify(source)
            for name in (*driver.DRIVER_HASHES, driver.SOURCE_NAME, "COPYING", "NOTICE.txt"):
                (source / name).write_bytes(name.encode())
            hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in driver.DRIVER_HASHES}
            with tarfile.open(source / driver.SOURCE_NAME, "w:gz") as archive:
                member = tarfile.TarInfo(f"usbip-win2-{driver.COMMIT}/LICENSE.txt")
                member.size = len(b"fixture license")
                archive.addfile(member, io.BytesIO(b"fixture license"))
            (source / "COPYING").write_bytes(b"fixture license")
            (source / "NOTICE.txt").write_bytes(driver.notice().encode("utf-8"))
            source_hash = hashlib.sha256((source / driver.SOURCE_NAME).read_bytes()).hexdigest()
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

    def test_driver_staging_rejects_changes_links_extras_and_forged_notices(self):
        from unittest.mock import Mock
        original_verify = driver.verify
        for mutation in (None, "after-check", "extra", "license", "notice", "link"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source"
                source.mkdir()
                for name in driver.DRIVER_HASHES: (source / name).write_bytes(name.encode())
                with tarfile.open(source / driver.SOURCE_NAME, "w:gz") as archive:
                    member = tarfile.TarInfo(f"usbip-win2-{driver.COMMIT}/LICENSE.txt")
                    member.size = len(b"fixture license")
                    archive.addfile(member, io.BytesIO(b"fixture license"))
                (source / "COPYING").write_bytes(b"fixture license")
                (source / "NOTICE.txt").write_bytes(driver.notice().encode("utf-8"))
                hashes = {name: hashlib.sha256((source / name).read_bytes()).hexdigest() for name in driver.DRIVER_HASHES}
                source_hash = hashlib.sha256((source / driver.SOURCE_NAME).read_bytes()).hexdigest()
                if mutation == "extra": (source / "injected.exe").write_bytes(b"unexpected")
                if mutation == "license": (source / "COPYING").write_bytes(b"changed license")
                if mutation == "notice": (source / "NOTICE.txt").write_bytes(b"changed notices")
                if mutation == "link":
                    target = source / "usbip2_ude.sys"
                    outside = root / "outside"
                    target.rename(outside)
                    try: target.symlink_to(outside)
                    except OSError:
                        # Windows without Developer Mode cannot create test symlinks.
                        continue
                checked = []
                def verify(path):
                    checked.append(path)
                    original_verify(path, Mock())
                    if mutation == "after-check" and path == source:
                        (source / "usbip2_ude.sys").write_bytes(b"changed after verification")
                output = root / "published"
                with patch.object(driver, "DRIVER_HASHES", hashes), patch.object(driver, "SOURCE_SHA256", source_hash), patch.object(driver, "verify", side_effect=verify):
                    if mutation:
                        with self.assertRaises(ValueError): driver.stage(output, root / "cache", source)
                        self.assertFalse(output.exists())
                    else:
                        driver.stage(output, root / "cache", source)
                        self.assertEqual({p.name for p in output.iterdir()}, set(driver.manifest()))
                        self.assertEqual(len(checked), 2)
                        self.assertNotEqual(checked[0], checked[1])
                self.assertFalse(any(root.glob("knightbus-driver-*")))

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
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Windows"), patch.object(package.platform, "machine", return_value="AMD64"), patch.object(driver, "stage") as prepare, patch.object(driver, "verify"), patch.object(package, "run") as command:
                package.main()
                prepare.assert_called_once()
                self.assertTrue(any(call.args[0] == "makensis" for call in command.call_args_list))
                installer = next(call for call in command.call_args_list if call.args[0] == "makensis")
                self.assertIn("/DSIGNED", installer.args)
                self.assertNotIn("/DOFFICIAL_RELEASE", installer.args)
                signing_env = installer.kwargs["env"]
                self.assertEqual(signing_env["KNIGHTBUS_SIGN_CERTIFICATE"], "A" * 40)
                self.assertEqual(Path(signing_env["KNIGHTBUS_SIGN_SCRIPT"]).name, "windows_sign.py")
                signed = [call.args[-1] for call in command.call_args_list if call.args[:2] == ("signtool", "sign")]
                self.assertEqual([Path(path).name for path in signed], [*names, "KnightBus-Setup-x64.exe"])

            self.assertEqual(len({p.name.casefold() for p in output.glob("*.exe")}), len(names))
            self.assertTrue((output / "install-driver.ps1").is_file())
            self.assertTrue((output / "windows-installation.ps1").is_file())
            self.assertFalse((output / "DRIVER-NOT-INCLUDED.txt").exists())
            self.assertTrue(output.with_suffix(".zip").is_file())
            args[args.index(str(output))] = str(root / "failed")
            with patch("sys.argv", args), patch.object(package.platform, "system", return_value="Windows"), patch.object(package.platform, "machine", return_value="AMD64"), patch.object(driver, "stage", side_effect=ValueError("driver unavailable")), patch.object(package, "run"):
                with self.assertRaises(ValueError): package.main()
            self.assertFalse((root / "failed.zip").exists())

if __name__ == "__main__": unittest.main()
