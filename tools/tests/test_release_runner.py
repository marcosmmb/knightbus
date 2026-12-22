"""Release orchestration must not hide failures or install unverified payloads."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('release_runner', ROOT / 'tests/release/run.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def test_windows_powershell_rebuilds_its_own_module_path(self):
        dump = 'Path=compiler;system\r\nPSModulePath=PowerShell 7\\Modules\r\nINCLUDE=SDK\r\n'
        with patch.dict(runner.os.environ, {'ProgramFiles(x86)': 'programs'}), \
                patch.object(Path, 'is_file', return_value=True), \
                patch.object(runner.subprocess, 'check_output', side_effect=['VS', dump.encode('utf-16le')]):
            self.assertEqual(runner.windows_compiler_environment(),
                             {'Path': 'compiler;system', 'INCLUDE': 'SDK'})

    @unittest.skipUnless(os.name == 'nt', 'Requires the Windows command interpreter')
    def test_compiler_environment_handles_spaces_and_unicode(self):
        with tempfile.TemporaryDirectory(suffix=' compiler ü space') as temporary:
            vcvars = Path(temporary) / 'VC/Auxiliary/Build/vcvars64.bat'
            vcvars.parent.mkdir(parents=True)
            vcvars.write_text('@echo off\nset "KNIGHTBUS_TEST_VALUE=one=two"\n', encoding='ascii')
            check_output = subprocess.check_output

            def execute(command, **kwargs):
                if isinstance(command, list) and command[0].endswith('vswhere.exe'):
                    return temporary
                return check_output(command, **kwargs)

            with patch.dict(runner.os.environ, {'ProgramFiles(x86)': temporary}), \
                    patch.object(runner.subprocess, 'check_output', side_effect=execute):
                environment = runner.windows_compiler_environment()
            self.assertEqual(environment['KNIGHTBUS_TEST_VALUE'], 'one=two')
            self.assertEqual(environment['KNIGHTBUS_TEST_VCVARS'], str(vcvars))

    def test_bad_windows_package_never_reaches_compiler_or_installer(self):
        failure = subprocess.CalledProcessError(1, 'verification')
        with patch.object(runner.sys, 'platform', 'win32'), \
                patch.object(runner.subprocess, 'run', side_effect=failure) as execute, \
                patch.object(runner, 'windows_compiler_environment') as compiler:
            with self.assertRaises(subprocess.CalledProcessError):
                runner.run(Path('packages with spaces'))
            compiler.assert_not_called()
            self.assertEqual(execute.call_count, 1)
            self.assertIn('--verify-only', execute.call_args.args[0])

    def test_windows_fixture_failure_propagates_and_retires_staging(self):
        staged = []

        def execute(command, **kwargs):
            if '--binaries' in command:
                directory = Path(command[command.index('--binaries') + 1])
                directory.mkdir()
                (directory / 'knightbus.dll').write_bytes(b'fixture')
                staged.append(directory)
            else:
                raise subprocess.CalledProcessError(1, command)

        with patch.object(runner.sys, 'platform', 'win32'), \
                patch.object(runner.subprocess, 'run', side_effect=execute), \
                patch.object(runner, 'windows_compiler_environment', return_value={}):
            with self.assertRaises(subprocess.CalledProcessError):
                runner.run(Path('packages with spaces'))
        self.assertEqual(len(staged), 1)
        self.assertFalse(staged[0].parent.exists())

    def test_compiler_setup_failure_propagates(self):
        with tempfile.TemporaryDirectory() as temporary:
            vcvars = Path(temporary) / 'VC/Auxiliary/Build/vcvars64.bat'
            vcvars.parent.mkdir(parents=True)
            vcvars.touch()
            with patch.dict(runner.os.environ, {'ProgramFiles(x86)': temporary}), \
                    patch.object(runner.subprocess, 'check_output', side_effect=[
                        temporary, subprocess.CalledProcessError(1, 'vcvars64'),
                    ]):
                with self.assertRaises(subprocess.CalledProcessError):
                    runner.windows_compiler_environment()


if __name__ == '__main__':
    unittest.main()
