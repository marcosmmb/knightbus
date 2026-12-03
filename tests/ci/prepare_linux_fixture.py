"""Provision the upstream dummy USB controller when a CI kernel omits it.

Build only the test controller against the running kernel's headers. Never
install it persistently or patch the production USB stack. Source digests pin
reviewable upstream releases; unsupported kernels fail instead of skipping tests.
"""
import argparse
import hashlib
from pathlib import Path
import platform
import re
import subprocess
import urllib.request

DOWNLOAD_SECONDS = 60
BUILD_SECONDS = 180
COMMAND_SECONDS = 30
GCC_MAJOR_DIVISOR = 10000  # Kconfig encodes major * 10000 + minor * 100 + patch.
SOURCES = {
    '6.8': '6892efeaca7d13e0f8ba172fac6b9607f9ac5c60de1a5f1812a57eb7998fd993',
    '7.0': '1bd7e705c0dc2c1881ea4eaaf644428db73e0df0e4e0df18f18e63b0660586c9',
}


def prepare(root):
    if Path('/sys/module/dummy_hcd').exists():
        return
    if subprocess.run(['modinfo', 'dummy_hcd'], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL, timeout=COMMAND_SECONDS).returncode == 0:
        subprocess.run(['sudo', 'modprobe', 'dummy_hcd'], check=True, timeout=COMMAND_SECONDS)
        return
    release = platform.release()
    version = '.'.join(release.split('.')[:2])
    if version not in SOURCES:
        raise RuntimeError(f'Kernel {release} omits dummy_hcd; add a verified upstream source digest for {version}')
    headers = Path('/lib/modules') / release / 'build'
    if not headers.exists():
        raise RuntimeError(f'Install linux-headers-{release} before building the fixture controller')
    root.mkdir(parents=True, exist_ok=True)
    url = f'https://raw.githubusercontent.com/torvalds/linux/v{version}/drivers/usb/gadget/udc/dummy_hcd.c'
    with urllib.request.urlopen(url, timeout=DOWNLOAD_SECONDS) as response:
        source = response.read()
    if hashlib.sha256(source).hexdigest() != SOURCES[version]:
        raise RuntimeError('Upstream dummy_hcd source digest mismatch')
    (root / 'dummy_hcd.c').write_bytes(source)
    (root / 'Makefile').write_text('obj-m := dummy_hcd.o\n')
    config = (headers / '.config').read_text()
    gcc = re.search(r'^CONFIG_GCC_VERSION=(\d+)$', config, re.MULTILINE)
    if not gcc or int(gcc[1]) == 0:
        raise RuntimeError('The fixture build requires a GCC-built kernel')
    compiler = f'gcc-{int(gcc[1]) // GCC_MAJOR_DIVISOR}'
    subprocess.run(['make', '-C', str(headers), f'M={root.resolve()}', f'CC={compiler}', 'modules'],
                   check=True, timeout=BUILD_SECONDS)
    load_controller(root / 'dummy_hcd.ko')


def load_controller(module):
    # insmod cannot resolve dependencies as modprobe does for installed modules.
    subprocess.run(['sudo', 'modprobe', 'udc-core'], check=True, timeout=COMMAND_SECONDS)
    subprocess.run(['sudo', 'insmod', str(module)], check=True, timeout=COMMAND_SECONDS)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    prepare(parser.parse_args().root)
