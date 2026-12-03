"""Provisioning must fail closed before loading an unverified kernel module."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import subprocess
from unittest import TestCase, main
from unittest.mock import MagicMock, patch

from prepare_linux_fixture import prepare, load_controller


class ProvisionTests(TestCase):
    def test_built_controller_loads_gadget_dependency_first(self):
        with patch('prepare_linux_fixture.subprocess.run') as run:
            load_controller(Path('dummy_hcd.ko'))
            self.assertEqual([c.args[0] for c in run.call_args_list], [
                ['sudo', 'modprobe', 'udc-core'], ['sudo', 'insmod', 'dummy_hcd.ko']])

    def test_dependency_failure_prevents_controller_load(self):
        with patch('prepare_linux_fixture.subprocess.run',
                   side_effect=subprocess.CalledProcessError(1, 'modprobe')) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                load_controller(Path('dummy_hcd.ko'))
            self.assertEqual(run.call_count, 1)

    def test_available_kernel_module_needs_no_download_or_build(self):
        with patch('prepare_linux_fixture.Path.exists', return_value=False), \
                patch('prepare_linux_fixture.subprocess.run', return_value=SimpleNamespace(returncode=0)) as run, \
                patch('prepare_linux_fixture.urllib.request.urlopen') as download:
            prepare(Path('/unused'))
            self.assertEqual(run.call_args.args[0], ['sudo', 'modprobe', 'dummy_hcd'])
            download.assert_not_called()

    def test_unsupported_kernel_is_not_silently_skipped(self):
        with patch('prepare_linux_fixture.Path.exists', return_value=False), \
                patch('prepare_linux_fixture.platform.release', return_value='99.0.0-test'), \
                patch('prepare_linux_fixture.subprocess.run', return_value=SimpleNamespace(returncode=1)):
            with self.assertRaisesRegex(RuntimeError, 'verified upstream source digest'):
                prepare(Path('/unused'))

    def test_source_digest_mismatch_prevents_build_and_load(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'changed source'
        with tempfile.TemporaryDirectory() as temporary, \
                patch('prepare_linux_fixture.Path.exists', side_effect=[False, True]), \
                patch('prepare_linux_fixture.platform.release', return_value='6.8.0-test'), \
                patch('prepare_linux_fixture.subprocess.run', return_value=SimpleNamespace(returncode=1)) as run, \
                patch('prepare_linux_fixture.urllib.request.urlopen', return_value=response):
            with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
                prepare(Path(temporary))
            self.assertEqual(run.call_count, 1)
            self.assertFalse((Path(temporary) / 'dummy_hcd.c').is_file())


if __name__ == '__main__':
    main()
