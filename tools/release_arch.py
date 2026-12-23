"""Inspect the actual release binaries, including members of static/import libraries."""
from functools import cache
import os
from pathlib import Path
import re
import shutil
import subprocess


@cache
def dumpbin():
    tool = shutil.which('dumpbin.exe')
    if tool:
        return tool
    vswhere = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    paths = subprocess.check_output([
        str(vswhere), '-latest', '-products', '*', '-requires',
        'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-find',
        r'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe',
    ], text=True).splitlines()
    if not paths:
        raise RuntimeError('Visual Studio x64 dumpbin is required to inspect release binaries')
    return sorted(paths)[-1]


def check_architecture(path, target):
    if target.endswith('-apple-darwin'):
        expected = 'arm64' if target.startswith('aarch64-') else 'x86_64'
        machines = subprocess.check_output(['xcrun', 'lipo', '-archs', path], text=True).split()
    elif target == 'x86_64-unknown-linux-gnu':
        expected = 'elf64-x86-64'
        headers = subprocess.check_output(['objdump', '-f', path], env=dict(os.environ, LC_ALL='C'),
                                          text=True, errors='replace')
        machines = re.findall(r'file format (\S+)', headers)
    elif target == 'x86_64-pc-windows-msvc':
        # IMAGE_FILE_MACHINE_AMD64. Import objects put the tag after "Machine:".
        expected = '8664'
        headers = subprocess.check_output([dumpbin(), '/nologo', '/headers', path],
                                          env=dict(os.environ, VSLANG='1033'),  # English headers
                                          text=True, errors='replace')
        machines = [first or second for first, second in re.findall(
            r'^\s*(?:([0-9a-f]+)\s+machine\b|machine\s*:\s*([0-9a-f]+)\b)', headers, re.I | re.M)]
    else:
        raise ValueError(f'Unsupported release target: {target}')
    if set(machines) != {expected}:
        raise ValueError(f'{path}: expected {expected}, found {sorted(set(machines)) or "no machine headers"}')
