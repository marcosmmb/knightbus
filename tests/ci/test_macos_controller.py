"""Unprivileged regressions for the real Objective-C controller bridge."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(sys.platform == 'darwin', 'Apple framework required')
class ControllerTests(unittest.TestCase):
    def test_control_staging_bounds_status_and_canceled_tokens(self):
        self.run_native('crates/importers/knightbus-macos-importer/tests/controller.m')

    def test_hid_fixture_rejects_control_output_fallback(self):
        self.run_native('tests/ci/usb-fixture-test.m')

    def run_native(self, source):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'controller-tests'
            subprocess.run(['clang', '-fobjc-arc', '-fblocks', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                            '-framework', 'Foundation', '-framework', 'IOUSBHost',
                            str(ROOT / source),
                            '-o', str(executable)], check=True, timeout=60)
            subprocess.run([str(executable)], check=True, timeout=30)
