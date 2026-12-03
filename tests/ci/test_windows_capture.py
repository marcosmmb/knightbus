"""Capture-driver installation cannot bypass integrity or readiness checks."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import windows_capture_driver as driver


class CaptureDriverTests(unittest.TestCase):
    def test_corrupt_installer_is_rejected_before_signature_or_execution(self):
        with tempfile.TemporaryDirectory() as root:
            package = Path(root) / 'driver.msi'
            package.write_bytes(b'corrupt')
            with patch.object(driver.subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'modified'):
                    driver.verify(package)
                run.assert_not_called()

    def test_invalid_signature_is_not_accepted_even_with_matching_digest(self):
        with tempfile.TemporaryDirectory() as root:
            package = Path(root) / 'driver.msi'
            package.write_bytes(b'fixture')
            with patch.object(driver, 'SHA256', hashlib.sha256(b'fixture').hexdigest()), \
                    patch.object(driver.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'signature')):
                with self.assertRaises(subprocess.CalledProcessError):
                    driver.verify(package)

    def test_required_reboot_is_a_failure_not_a_silent_native_test_skip(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b'fixture'
        with tempfile.TemporaryDirectory() as root, \
                patch.object(driver.urllib.request, 'urlopen', return_value=response), \
                patch.object(driver, 'verify'), \
                patch.object(driver.subprocess, 'run', return_value=subprocess.CompletedProcess([], driver.REBOOT_REQUIRED)) as run:
            with self.assertRaisesRegex(RuntimeError, 'reboot'):
                driver.install(Path(root))
            self.assertEqual(run.call_count, 1)


if __name__ == '__main__':
    unittest.main()
