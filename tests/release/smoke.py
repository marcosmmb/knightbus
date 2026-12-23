#!/usr/bin/env python3
"""Verify independently packaged SDK/service, then exercise their real C ABI/IPC.

No device is captured. Optional duration runs a control-plane soak; native USB
coverage remains in the native integration matrix. Windows uses --verify-only
and the existing ordinary-account C/C++ runner on --binaries output.
"""
import argparse
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from release import compatibility, normalized_archive

STARTUP_SECONDS = 15
POLL_SECONDS = 0.05
CALL_TIMEOUT_MS = 2000
SHUTDOWN_SECONDS = 10
MINIMUM_CYCLES = 100
CALLS_PER_CONNECTION = 25
ERROR_INVALID = 1
ERROR_VERSION = 7
MAX_RSS_GROWTH_KIB = 64 * 1024


def verify(directory, component):
    metadata = json.loads((directory/'release.json').read_text())
    if metadata['component'] != component or metadata['compatibility'] != compatibility():
        raise ValueError('Wrong component or incompatible release manifest')
    expected = set()
    for record in (directory/'SHA256SUMS').read_text().splitlines():
        digest, name = record.split('  ', 1)
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts or name in expected:
            raise ValueError('Unsafe or duplicate checksum entry')
        path = directory/relative
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f'Package integrity failed: {name}')
        expected.add(name)
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p.name != 'SHA256SUMS'}
    if actual != expected:
        raise ValueError('Package has missing or unlisted files')
    if metadata['bundled_drivers']:
        raise ValueError('Independent components must not bundle drivers')
    forbidden = ('knightbus-desktop*', '*.app') if component != 'desktop' else ('knightbusd*', '*launcher*', 'uninstall-windows.ps1')
    for pattern in forbidden:
        if any(directory.glob(pattern)):
            raise ValueError('Component ownership violation')
    return metadata


def library_api(path):
    dll = c.CDLL(str(path))
    dll.kb_version.restype = c.c_char_p
    for name in ('kb_abi_version','kb_json_version'):
        getattr(dll,name).restype = c.c_uint32
    dll.kb_control_version.restype = c.c_uint16
    dll.kb_service_open.argtypes = [c.c_uint32,c.c_char_p,c.c_size_t,c.POINTER(c.c_void_p)]
    dll.kb_service_open.restype = c.c_uint16
    dll.kb_call_json.argtypes = [c.c_void_p,c.c_uint32,c.c_char_p,c.c_size_t,c.c_uint64,c.POINTER(c.c_void_p)]
    dll.kb_call_json.restype = c.c_uint16
    dll.kb_buffer_data.argtypes = [c.c_void_p];dll.kb_buffer_data.restype = c.c_void_p
    dll.kb_buffer_len.argtypes = [c.c_void_p];dll.kb_buffer_len.restype = c.c_size_t
    dll.kb_buffer_free.argtypes = [c.c_void_p];dll.kb_buffer_free.restype = None
    dll.kb_close.argtypes = [c.c_void_p];dll.kb_close.restype = c.c_uint16
    return dll


def request(dll,handle,value,expected=0,version=None):
    buffer=c.c_void_p()
    status=dll.kb_call_json(handle,dll.kb_json_version() if version is None else version,
                            value,len(value),CALL_TIMEOUT_MS,c.byref(buffer))
    if status != expected:
        raise AssertionError(f'Unexpected SDK status {status}, expected {expected}')
    if expected:
        if buffer.value: raise AssertionError('Failure retained a response allocation')
        return None
    if not buffer.value: raise AssertionError('Missing successful response')
    try:
        return json.loads(c.string_at(dll.kb_buffer_data(buffer),dll.kb_buffer_len(buffer)))
    finally:
        dll.kb_buffer_free(buffer)


def rss(pid):
    return int(subprocess.check_output(['ps','-o','rss=','-p',str(pid)],text=True).strip())


def stop_fixture(daemon, cli):
    """Reap only our isolated test daemon before its temporary directory goes away."""
    if daemon.poll() is not None:
        return
    try:
        subprocess.run([*cli, 'shutdown'], capture_output=True, timeout=SHUTDOWN_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        # Preserve the original test failure even when control IPC is broken.
        pass
    try:
        daemon.wait(timeout=SHUTDOWN_SECONDS)
    except subprocess.TimeoutExpired:
        daemon.terminate()
        try:
            daemon.wait(timeout=SHUTDOWN_SECONDS)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()


def exercise(sdk,service,duration):
    suffix='.exe' if os.name == 'nt' else ''
    library=sdk/'lib'/('knightbus.dll' if suffix else 'libknightbus.dylib' if sys.platform=='darwin' else 'libknightbus.so')
    dll=library_api(library)
    versions=compatibility()
    if (dll.kb_abi_version(),dll.kb_control_version()) != (versions['c_abi'],versions['ipc_schema']):
        raise AssertionError('Library/header version mismatch')
    expected_version=json.loads((sdk/'release.json').read_text())['version']
    if dll.kb_version().decode() != expected_version: raise AssertionError('Library build stamp mismatch')
    with tempfile.TemporaryDirectory(prefix='kb-release-',dir='/tmp' if not suffix else None) as temporary:
        root=Path(temporary);root.chmod(0o700)
        endpoint=str(root/'control') if not suffix else rf'\\.\pipe\kb-release-{os.getpid()}'
        cli=[str(service/('knightbus'+suffix)),'manage',endpoint]
        with (root/'daemon.log').open('w+') as log:
            daemon=subprocess.Popen([str(service/('knightbusd'+suffix)),'--desktop',str(root/'identity'),endpoint,
                                      '--identity-protection','owner-only'],stdout=log,stderr=log)
            cycles=0;baseline=0;peak=0
            try:
                deadline=time.monotonic()+STARTUP_SECONDS
                while time.monotonic()<deadline:
                    if daemon.poll() is not None:
                        log.seek(0);raise RuntimeError(log.read())
                    if subprocess.run([*cli,'info'],capture_output=True,timeout=SHUTDOWN_SECONDS).returncode==0:break
                    time.sleep(POLL_SECONDS)
                else: raise TimeoutError('Packaged service did not start')
                baseline=rss(daemon.pid)
                peak=baseline
                started=time.monotonic()
                encoded=endpoint.encode()
                while cycles<MINIMUM_CYCLES or time.monotonic()-started<duration:
                    handle=c.c_void_p()
                    if dll.kb_service_open(dll.kb_abi_version()+1,encoded,len(encoded),c.byref(handle)) != ERROR_VERSION or handle.value:
                        raise AssertionError('ABI mismatch was not rejected safely')
                    if dll.kb_service_open(dll.kb_abi_version(),encoded,len(encoded),c.byref(handle)):
                        raise AssertionError('Cannot open packaged service')
                    try:
                        for _ in range(CALLS_PER_CONNECTION):
                            if request(dll,handle,b'{"kind":"control","value":["list"]}') != {'devices':[]}:
                                raise AssertionError('Unexpected device inventory')
                        request(dll,handle,b'invalid',ERROR_INVALID)
                        request(dll,handle,b'{}',ERROR_VERSION,version=dll.kb_json_version()+1)
                    finally:
                        if dll.kb_close(handle):raise AssertionError('SDK connection did not retire')
                    cycles+=1
                    if cycles % MINIMUM_CYCLES == 0:
                        peak=max(peak,rss(daemon.pid))
                        if peak-baseline>MAX_RSS_GROWTH_KIB:raise AssertionError('Control soak exceeded memory growth allowance')
                subprocess.run([*cli,'shutdown'],check=True,capture_output=True,timeout=SHUTDOWN_SECONDS)
                if daemon.wait(timeout=SHUTDOWN_SECONDS):raise AssertionError('Service shutdown failed')
                return dict(cycles=cycles,requests=cycles*CALLS_PER_CONNECTION,seconds=time.monotonic()-started,
                            baseline_rss_kib=baseline,peak_rss_kib=peak,clean_shutdown=True)
            finally:
                stop_fixture(daemon, cli)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk',type=Path,required=True)
    parser.add_argument('--service',type=Path,required=True)
    parser.add_argument('--desktop',type=Path)
    parser.add_argument('--seconds',type=int,default=0)
    parser.add_argument('--verify-only',action='store_true')
    parser.add_argument('--binaries',type=Path,help='Stage verified runtime files for the ordinary-account Windows C/C++ runner')
    parser.add_argument('--report',type=Path)
    args=parser.parse_args()
    sdk,service=args.sdk.resolve(),args.service.resolve()
    a,b=verify(sdk,'sdk'),verify(service,'service')
    if (a['version'],a['target'],a['source_commit']) != (b['version'],b['target'],b['source_commit']):
        raise ValueError('Mixed SDK/service artifacts')
    if args.desktop:
        desktop=verify(args.desktop.resolve(),'desktop')
        if desktop['version']!=a['version']:raise ValueError('Mixed desktop version')
    if args.binaries:
        args.binaries.mkdir(parents=True,exist_ok=False)
        for path in list((sdk/'lib').iterdir()) + [service/'knightbus.exe',service/'knightbusd.exe']:
            shutil.copy2(path,args.binaries/path.name)
    # Re-create each normalized archive twice to verify deterministic packaging.
    with tempfile.TemporaryDirectory() as temporary:
        for directory in (sdk,service):
            one,two=Path(temporary)/'a.zip',Path(temporary)/'b.zip'
            normalized_archive(directory,one,315532800);normalized_archive(directory,two,315532800)
            if one.read_bytes()!=two.read_bytes():raise AssertionError('Non-reproducible archive')
            one.unlink();two.unlink()
    result={'verified':True} if args.verify_only else exercise(sdk,service,args.seconds)
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))

if __name__=='__main__':main()
