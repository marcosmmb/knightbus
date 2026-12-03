"""Create an OS-visible HID peripheral on Linux's dummy USB controller.

The kernel controller is a local virtual cable. All cross-host forwarding still
runs through the real KnightBus exporter, transport and native importer.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

VENDOR = '1209'
PRODUCT = '4b01'
TIMEOUT = 30
POLL = .05
UDC = 'dummy_udc.0'
UDC_DRIVER = 'dummy_udc'
RAW_GADGET = Path('/dev/raw-gadget')
# /proc/PID/stat fields after the parenthesized comm start at field 3.
START_TIME_INDEX = 22 - 3


def process_identity(pid):
    try:
        fields = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(')', 1)[1].split()
        return fields[START_TIME_INDEX]
    except FileNotFoundError:
        return None


def devices():
    return [p for p in Path('/sys/bus/usb/devices').iterdir()
            if (p / 'idVendor').exists() and (p / 'idVendor').read_text().strip() == VENDOR
            and (p / 'idProduct').read_text().strip() == PRODUCT]


def create(root, uid):
    if devices() or (root / 'fixture-state.json').exists():
        raise RuntimeError('Refusing to reuse an existing fixture')
    root.mkdir(parents=True, exist_ok=True)
    state = {'processes': []}
    def save():
        (root / 'fixture-state.json').write_text(json.dumps(state))
    save()
    try:
        for module in ('dummy_hcd', 'raw_gadget'):
            # A CI-built dummy_hcd may already be loaded without being installed.
            if not (Path('/sys/module') / module).exists():
                subprocess.run(['modprobe', module], check=True, timeout=TIMEOUT)
        function = Path('/sys/class/udc') / UDC / 'function'
        if function.read_text().strip():
            raise RuntimeError('Fixture controller is already in use')
        deadline = time.monotonic() + TIMEOUT
        while not RAW_GADGET.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError('Raw Gadget device node was not created')
            time.sleep(POLL)
        ready = root / 'gadget-ready'
        ready.unlink(missing_ok=True)
        with (root / 'gadget-echo.log').open('w') as log:
            gadget = subprocess.Popen([sys.executable, str(Path(__file__).with_name('linux_raw_hid.py')),
                                       str(root), UDC_DRIVER, UDC], stdout=log, stderr=log, start_new_session=True)
        state['processes'].append({'pid': gadget.pid, 'started': process_identity(gadget.pid)})
        save()
        while not ready.exists() or not devices():
            if gadget.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError('Raw HID fixture failed: ' + (root / 'gadget-echo.log').read_text())
            time.sleep(POLL)
        device = devices()[0]
        state['busid'] = device.name
        bus, address = (int((device / key).read_text()) for key in ('busnum', 'devnum'))
        node = Path(f'/dev/bus/usb/{bus:03}/{address:03}')
        os.chown(node, uid, -1)
        state['registry'] = device.stat().st_ino
        save()
        return state
    except BaseException:
        cleanup(root)
        raise


def cleanup(root):
    state_file = root / 'fixture-state.json'
    if not state_file.exists():
        return
    state = json.loads(state_file.read_text())
    for process in reversed(state['processes']):
        pid = process['pid']
        started = process_identity(pid)
        if started is None:
            continue
        if started != process['started']:
            raise RuntimeError('Fixture PID was reused; refusing to terminate it')
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    state_file.unlink()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['create', 'cleanup'])
    parser.add_argument('root', type=Path)
    parser.add_argument('--uid', type=int, default=os.getuid())
    args = parser.parse_args()
    if args.mode == 'create':
        print(json.dumps(create(args.root, args.uid)))
    else:
        cleanup(args.root)
