"""Provisioning must fail closed before loading an unverified kernel module."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
from unittest import TestCase, main
from unittest.mock import MagicMock, patch

from prepare_linux_fixture import prepare


class ProvisionTests(TestCase):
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
