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
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'controller-tests'
            subprocess.run(['clang', '-fobjc-arc', '-fblocks', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                            '-framework', 'Foundation', '-framework', 'IOUSBHost',
                            str(ROOT / 'crates/importers/knightbus-macos-importer/tests/controller.m'),
                            '-o', str(executable)], check=True, timeout=60)
            subprocess.run([str(executable)], check=True, timeout=30)
