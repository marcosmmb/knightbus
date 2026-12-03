"""Install the pinned, signed upstream UsbDk runtime for native Windows capture."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import urllib.request

VERSION = '1.0.22'
NAME = f'UsbDk_{VERSION}_x64.msi'
URL = f'https://github.com/daynix/UsbDk/releases/download/v1.00-22/{NAME}'
SHA256 = '91f6f695e1e13c656024e6d3b55620bf08d8835ef05ee0496935ba6bb62466a5'
DOWNLOAD_SECONDS = 60
INSTALL_SECONDS = 180
MAX_BYTES = 16 * 1024 * 1024
REBOOT_REQUIRED = 3010


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256:
        raise ValueError('Unrecognized or modified UsbDk installer')
    escaped = str(path.resolve()).replace("'", "''")
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
        f"$ErrorActionPreference='Stop'; if ((Get-AuthenticodeSignature '{escaped}').Status -ne 'Valid') {{ throw 'UsbDk signature is invalid' }}"],
        check=True, timeout=DOWNLOAD_SECONDS)


def install(root):
    root.mkdir(parents=True, exist_ok=True)
    package = root / NAME
    with urllib.request.urlopen(URL, timeout=DOWNLOAD_SECONDS) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('Oversized UsbDk installer')
    package.write_bytes(data)
    verify(package)
    result = subprocess.run(['msiexec.exe', '/i', str(package.resolve()), '/qn', '/norestart',
                             '/l*v', str((root / 'usbdk-install.log').resolve())], timeout=INSTALL_SECONDS)
    if result.returncode == REBOOT_REQUIRED:
        raise RuntimeError('UsbDk requires a reboot before native capture can be tested')
    result.check_returncode()
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                    "$ErrorActionPreference='Stop'; if ((Get-Service UsbDk).Status -ne 'Running') { throw 'UsbDk is not running' }"],
                   check=True, timeout=DOWNLOAD_SECONDS)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    install(parser.parse_args().root)
