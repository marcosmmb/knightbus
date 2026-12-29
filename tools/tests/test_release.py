"""Release boundary regressions; native payload tests live in tests/release."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release
import release_inventory
import release_arch

EPOCH = 1700000000


class ReleaseTests(unittest.TestCase):
    def test_normalized_archive_is_independent_of_mtime_and_parent_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / 'payload'
            payload.mkdir()
            (payload / 'binary.exe').write_bytes(b'example')
            (payload / 'binary.exe').chmod(0o755)
            (payload / 'notice').write_bytes(b'license')
            (payload / 'notice').chmod(0o644)
            release.normalized_archive(payload, root / 'a.zip', EPOCH)
            os.utime(payload / 'binary.exe', (EPOCH + 100, EPOCH + 100))
            payload.rename(root / 'elsewhere')
            release.normalized_archive(root / 'elsewhere', root / 'b.zip', EPOCH)
            self.assertEqual((root / 'a.zip').read_bytes(), (root / 'b.zip').read_bytes())
            with zipfile.ZipFile(root / 'a.zip') as archive:
                self.assertEqual(archive.namelist(), ['binary.exe', 'notice'])
                self.assertEqual(archive.getinfo('binary.exe').external_attr >> 16 & 0o777, 0o755)
                self.assertEqual(archive.getinfo('notice').external_attr >> 16 & 0o777, 0o644)

    def test_archive_refuses_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / 'payload'
            payload.mkdir()
            try:
                (payload / 'link').symlink_to(root / 'outside')
            except OSError:
                self.skipTest('symlinks unavailable')
            with self.assertRaises(ValueError):
                release.normalized_archive(payload, root / 'out.zip', EPOCH)

    def test_daemon_and_cli_stamps_are_accepted_but_other_output_is_not(self):
        for text in ('KnightBus v0.1.0-1234567', 'KnightBus daemon v0.1.0-1234567'):
            with patch.object(release.package.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, text)):
                self.assertEqual(release.package.product_version(Path('fixture')), 'v0.1.0-1234567')
        with patch.object(release.package.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'unexpected v0.1.0')):
            with self.assertRaises(ValueError): release.package.product_version(Path('fixture'))

    def test_dependency_closure_excludes_dev_only_edges_and_unreachable_packages(self):
        packages = [dict(id=n, name=n, source=None if n == 'app' else 'registry+test') for n in ['app','normal','build','dev','unused']]
        nodes = [dict(id='app', deps=[dict(pkg=n, dep_kinds=[dict(kind=k)]) for n,k in [('normal',None),('build','build'),('dev','dev')]])]
        nodes += [dict(id=n, deps=[]) for n in ['normal','build','dev','unused']]
        result, edges = release_inventory.dependencies(dict(packages=packages, resolve=dict(nodes=nodes)), ['app'])
        self.assertEqual({p['name'] for p in result}, {'app','normal','build'})
        self.assertEqual(set(edges), {('app','normal'), ('app','build')})

    def test_official_signing_gates_run_before_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = argparse.Namespace(component='sdk', output=Path(temporary)/'out', sign=None,
                team_id=None, notary_profile=None, windows_certificate=None, timestamp_url=None,
                release_version=True, allow_unsigned=False, skip_build=False)
            for system,target in [('Darwin','aarch64-apple-darwin'),('Windows','x86_64-pc-windows-msvc')]:
                with self.subTest(system=system), patch.object(release, 'output') as command:
                    with self.assertRaises(ValueError): release.validate(args,system,target)
                    command.assert_not_called()
            args.skip_build=True
            with self.assertRaises(ValueError): release.validate(args,'Linux','x86_64-unknown-linux-gnu')

    def test_license_download_rejects_modified_content_and_moving_references(self):
        digest = hashlib.sha256(b"reviewed").hexdigest()
        with patch.object(release_inventory.urllib.request, "urlopen", return_value=io.BytesIO(b"changed")) as get:
            with self.assertRaises(ValueError):
                release_inventory.download_notice("org/repo/main/LICENSE", digest)
            get.assert_not_called()
            with self.assertRaisesRegex(ValueError, "Invalid release notice"):
                release_inventory.download_notice("org/repo/" + "a" * 40 + "/LICENSE", digest)

    def test_objc_licenses_require_full_terms_and_keep_both_notices(self):
        pins = json.loads(release_inventory.NOTICE_PINS.read_text())
        package = dict(name="block2", version="0.6.2", license="MIT")
        with patch.object(release_inventory, "download_notice", return_value=b"See https://opensource.org/license/MIT"):
            with self.assertRaisesRegex(ValueError, "Incomplete MIT"):
                release_inventory.pinned_notices(package, pins)
        with patch.object(release_inventory, "download_notice", return_value=(release.ROOT / "LICENSE").read_bytes()):
            texts = release_inventory.pinned_notices(package, pins)
            self.assertTrue({"LICENSE-MIT.txt", "LICENSE.txt"} <= texts.keys())
            with self.assertRaisesRegex(ValueError, "no bundled license"):
                release_inventory.pinned_notices(dict(package, version="unknown"), pins)

    def test_copying_source_file_is_not_a_license(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "copying.rs").write_text("fn copy() {}")
            package = dict(name="objc2-foundation", manifest_path=str(root / "Cargo.toml"))
            self.assertEqual(list(release_inventory.license_files(package)), [])

    def test_architecture_rejects_wrong_mixed_and_unreadable_headers(self):
        for target, valid, wrong in (
            ('aarch64-apple-darwin', 'arm64', 'x86_64'),
            ('x86_64-apple-darwin', 'x86_64', 'arm64'),
            ('x86_64-unknown-linux-gnu', 'a.o: file format elf64-x86-64', 'b.o: file format elf64-aarch64'),
            ('x86_64-pc-windows-msvc', ' 8664 machine (x64)\n Machine : 8664 (x64)', ' Machine : AA64 (ARM64)'),
        ):
            with self.subTest(target=target), patch.object(release_arch, 'dumpbin', return_value='dumpbin'), \
                    patch.object(subprocess, 'check_output', return_value=valid) as inspect:
                release_arch.check_architecture(Path('library'), target)
                for headers in ('', wrong, valid + '\n' + wrong):
                    inspect.return_value = headers
                    with self.assertRaises(ValueError):
                        release_arch.check_architecture(Path('library'), target)

    def test_header_contract_matches_implementation(self):
        self.assertGreater(release.compatibility()['ipc_schema'], 0)

    def test_stale_or_unknown_binary_cannot_claim_current_source_commit(self):
        commit = '1234567' + 'a' * 33
        release.verify_build_version('v' + release.VERSION + '-1234567', commit, False)
        for stale in ('-7654321', '-unknown', ''):
            with self.assertRaises(ValueError):
                release.verify_build_version('v' + release.VERSION + stale, commit, False)

    def test_sdk_staging_contains_no_applications_or_drivers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binaries = root/'target/release'
            binaries.mkdir(parents=True)
            names = ('libknightbus.so','libknightbus.a')
            for name in names:
                (binaries/name).write_bytes(name.encode())
            directory=root/'payload';directory.mkdir()
            args=argparse.Namespace(target_dir=root/'target',component='sdk',release_version=False)
            with patch.object(release,'sdk_version',return_value='v'+release.VERSION+'-1234567'):
                with patch.object(release, 'check_architecture') as inspect:
                    release.stage(args,'Linux',directory,'x86_64-unknown-linux-gnu')
                self.assertEqual({c.args[0].name for c in inspect.call_args_list}, set(names))
            self.assertTrue((directory/'include/knightbus.hpp').is_file())
            self.assertFalse((directory/'knightbusd').exists())
            self.assertFalse((directory/'driver').exists())
            self.assertEqual({p.name for p in (directory/'lib').iterdir()}, {*names, 'pkgconfig'})
            metadata = (directory / 'lib/pkgconfig/knightbus.pc').read_text()
            self.assertIn('prefix=${pcfiledir}/../..', metadata)
            self.assertIn(f'Version: {release.VERSION}-1234567', metadata)
            self.assertIn('Libs: -L${libdir} -lknightbus', metadata)
            self.assertIn('Cflags: -I${includedir}', metadata)
            self.assertNotIn(str(root), metadata)

    def test_linux_desktop_stages_only_the_verified_manager(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binaries = root / 'target/release'
            binaries.mkdir(parents=True)
            for name in ('knightbus-desktop', 'knightbusd', 'knightbus'):
                (binaries / name).write_bytes(b'ELF fixture')
            payload = root / 'payload'
            payload.mkdir()
            target = 'x86_64-unknown-linux-gnu'
            args = argparse.Namespace(target_dir=root / 'target', component='desktop', release_version=False)
            version = 'v' + release.VERSION + '-1234567'
            with patch.object(release.package, 'product_version', return_value=version), patch.object(
                    release, 'check_architecture') as inspect:
                release.stage(args, 'Linux', payload, target)
            inspect.assert_called_once_with(payload / 'knightbus-desktop', target)
            self.assertEqual([p.name for p in payload.glob('knightbus*')], ['knightbus-desktop'])

    def test_debian_version_distinguishes_prereleases_and_development_builds(self):
        version = release.linux_desktop.debian_version
        self.assertEqual(version('v1.2.3'), '1.2.3')
        self.assertEqual(version('v1.2.3-rc.2'), '1.2.3~rc.2')
        self.assertEqual(version('v1.2.3-rc.2-1234567'), '1.2.3~rc.2~1234567')

    def test_desktop_staging_has_no_shared_service_or_driver(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);binaries=root/'target/release';binaries.mkdir(parents=True)
            (binaries/'knightbus-desktop.exe').write_bytes(b'gui')
            directory=root/'payload';directory.mkdir()
            args=argparse.Namespace(target_dir=root/'target',component='desktop',release_version=False)
            with patch.object(release.package,'product_version',return_value='v'+release.VERSION+'-1234567'):
                with patch.object(release, 'check_architecture') as inspect:
                    release.stage(args,'Windows',directory,'x86_64-pc-windows-msvc')
                inspect.assert_called_once_with(directory/'knightbus-desktop.exe', 'x86_64-pc-windows-msvc')
            self.assertEqual([p.name for p in directory.glob('*.exe')],['knightbus-desktop.exe'])
            self.assertFalse((directory/'uninstall-windows.ps1').exists())

if __name__ == '__main__': unittest.main()
