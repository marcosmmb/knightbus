#!/usr/bin/env python3
"""Test native release packages, including platform-specific installation checks."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SHORT_SOAK_SECONDS = 30


def windows_compiler_environment():
    """Import the x64 Visual Studio environment without changing the caller's shell."""
    vswhere = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    installation = subprocess.check_output([
        str(vswhere), '-latest', '-products', '*', '-requires',
        'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath',
    ], text=True).strip()
    if not installation:
        raise RuntimeError('Visual Studio x64 C/C++ build tools are required')
    vcvars = Path(installation) / 'VC/Auxiliary/Build/vcvars64.bat'
    if not vcvars.is_file():
        raise FileNotFoundError(vcvars)
    # Keep the discovered path out of shell source. /u preserves Unicode paths
    # in the environment dump; && prevents tests after a failed compiler setup.
    environment = dict(os.environ, KNIGHTBUS_TEST_VCVARS=str(vcvars))
    # cmd uses different quoting from native executables: pass its fixed command
    # line directly rather than Python's C-runtime argument-list quoting.
    output = subprocess.check_output(
        'cmd.exe /d /u /s /c "call "%KNIGHTBUS_TEST_VCVARS%" >nul && set"',
        env=environment,
    ).decode('utf-16le')
    # GitHub runs Python under PowerShell 7. Let Windows PowerShell 5.1
    # initialize its own module paths so it loads matching security cmdlets.
    variables = (line.split('=', 1) for line in output.splitlines()
                 if '=' in line and not line.startswith('='))
    return {key: value for key, value in variables if key.casefold() != 'psmodulepath'}


def run(packages, seconds=SHORT_SOAK_SECONDS, report=None):
    packages = packages.resolve()
    command = [sys.executable, str(ROOT / 'tests/release/smoke.py'),
               '--sdk', str(packages / 'sdk'), '--service', str(packages / 'service'),
               '--report', str(report or packages / 'smoke.json')]
    if sys.platform in ('darwin', 'linux'):
        command.extend(['--desktop', str(packages / 'desktop')])
    if sys.platform != 'win32':
        subprocess.run([*command, '--seconds', str(seconds)], check=True, cwd=ROOT)
        if sys.platform == 'linux':
            subprocess.run(['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable,
                            str(ROOT / 'tests/release/linux_ui.py'), str(packages)], check=True, cwd=ROOT)
        return
    # Verification must succeed before running any installer. Stage runtime
    # files privately and retire them even if compilation or a fixture fails.
    with tempfile.TemporaryDirectory(prefix='knightbus-release-') as temporary:
        binaries = Path(temporary) / 'runtime'
        subprocess.run([*command, '--desktop', str(packages / 'desktop'),
                        '--verify-only', '--binaries', str(binaries)], check=True, cwd=ROOT)
        subprocess.run([
            'powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', str(ROOT / 'tests/sdk-client/windows.ps1'),
            '-Binaries', str(binaries), '-Include', str(packages / 'sdk/include'),
            '-DesktopInstaller', str(packages / 'desktop/KnightBus-Desktop-Setup-x64.exe'),
            '-Python', sys.executable,
        ], check=True, cwd=ROOT, env=windows_compiler_environment())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packages', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=SHORT_SOAK_SECONDS,
                        help='Minimum Mac/Linux control-soak duration')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    run(args.packages, args.seconds, args.report.resolve() if args.report else None)


if __name__ == '__main__':
    main()
