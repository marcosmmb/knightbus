#!/usr/bin/env python3
"""Compile a consumer using only the extracted Linux SDK and pkg-config."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import zipfile


def check(archive):
    with tempfile.TemporaryDirectory() as temporary:
        sdk = Path(temporary).resolve()
        with zipfile.ZipFile(archive) as package:
            package.extractall(sdk)

        # Exclude system packages so an installed SDK cannot mask a broken ZIP.
        env = dict(os.environ, PKG_CONFIG_PATH='', PKG_CONFIG_LIBDIR=str(sdk / 'lib/pkgconfig'))

        def query(*args):
            return subprocess.check_output(['pkg-config', *args, 'knightbus'], env=env, text=True).strip()

        query('--validate')
        for variable, directory in [('includedir', 'include'), ('libdir', 'lib')]:
            if Path(query(f'--variable={variable}')).resolve() != sdk / directory:
                raise ValueError(f'{variable} does not resolve inside the extracted SDK')

        client = sdk / 'check'
        flags = shlex.split(query('--cflags', '--libs'))
        subprocess.run(['cc', '-x', 'c', '-', '-o', client, *flags], check=True, text=True, input='''
#include <knightbus.h>
#include <stdio.h>
int main(void) {
    if (kb_abi_version() != KB_ABI_VERSION) return 1;
    puts(kb_version());
    return 0;
}
''')
        runtime = dict(os.environ, LD_LIBRARY_PATH=str(sdk / 'lib'))
        version = subprocess.check_output([client], env=runtime, text=True).strip()
        if version != 'v' + query('--modversion'):
            raise ValueError('pkg-config and the loaded KnightBus SDK disagree on version')


if __name__ == '__main__':
    check(sys.argv[1])
