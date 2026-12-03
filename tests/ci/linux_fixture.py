"""OS USB gadget fixture. System USB/IP only exposes the peripheral locally.

No KnightBus forwarding code is implemented here. All test network traffic goes
through the real adapters; the reference connection is a loopback fixture cable.
"""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

VENDOR = '1209'
PRODUCT = '4b01'
REPORT_BYTES = 8
INITIAL = bytes.fromhex('4b 42 01 23 45 67 89 ab')
REPORT = bytes.fromhex('06 00 ff 09 01 a1 01 15 00 26 ff 00 75 08 95 08 09 01 81 02 09 02 91 02 c0')
PORT = 39475
TIMEOUT = 30
POLL = .05
LIFETIME = 1200
CONTROLLER = Path('/sys/devices/platform/vhci_hcd.0')
GADGET = Path('/sys/kernel/config/usb_gadget/knightbus-ci')
UDC = 'usbip-vudc.0'
# Kernel vhci status columns: hub, port, state, speed, device, socket, bus ID.
PORT_COLUMN = 1
STATE_COLUMN = 2
DEVICE_COLUMN = 4
EMPTY_PORT_STATE = '004'
PERMISSION_BITS = 0o777


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True, timeout=TIMEOUT).stdout


def tool(name):
    override = os.environ.get(name.upper() + '_TOOL')
    if override:
        return override
    import shutil
    candidate = shutil.which(name)
    if candidate:
        try:
            run(candidate, '--version')
            return candidate
        except subprocess.CalledProcessError:
            pass
    paths = sorted(Path('/usr/lib/linux-tools').glob('*/' + name))
    if not paths:
        raise RuntimeError(f'{name} userspace tool is missing')
    return str(paths[-1])


def devices():
    return [p for p in Path('/sys/bus/usb/devices').iterdir()
            if (p / 'idVendor').exists() and (p / 'idVendor').read_text().strip() == VENDOR
            and (p / 'idProduct').read_text().strip() == PRODUCT]


def create(root, uid):
    if GADGET.exists() or list(Path('/dev').glob('hidg*')) or devices():
        raise RuntimeError('Refusing to reuse an existing fixture or HID gadget')
    root.mkdir(parents=True, exist_ok=True)
    state = {'firewall': False, 'gadget': False, 'port': None, 'processes': []}
    def save():
        (root / 'fixture-state.json').write_text(json.dumps(state))
    save()
    try:
        for module in ('vhci_hcd', 'usbip_vudc', 'libcomposite'):
            run('modprobe', module)
        if not Path('/sys/kernel/config/usb_gadget').exists():
            run('mount', '-t', 'configfs', 'none', '/sys/kernel/config')
        for path in Path('/sys/kernel/config/usb_gadget').glob('*/UDC'):
            if path.read_text().strip() == UDC:
                raise RuntimeError('Fixture controller is already in use')
        attach = CONTROLLER / 'attach'
        info = attach.stat()
        state['attach'] = [info.st_uid, info.st_gid, info.st_mode & PERMISSION_BITS]
        os.chown(attach, uid, -1)
        save()
        GADGET.mkdir()
        state['gadget'] = True
        save()
        def put(path, value):
            (GADGET / path).write_bytes(value if isinstance(value, bytes) else str(value).encode())
        for path, value in {'idVendor': '0x' + VENDOR, 'idProduct': '0x' + PRODUCT,
                            'bcdUSB': '0x0200', 'bcdDevice': '0x0100', 'bMaxPacketSize0': '64'}.items():
            put(path, value)
        (GADGET / 'strings/0x409').mkdir()
        for key, value in {'manufacturer': 'KnightBus CI', 'product': 'Native HID fixture', 'serialnumber': 'knightbus-ci'}.items():
            put('strings/0x409/' + key, value)
        (GADGET / 'configs/c.1').mkdir()
        put('configs/c.1/bmAttributes', '0x80')
        put('configs/c.1/MaxPower', '100')
        (GADGET / 'functions/hid.usb0').mkdir()
        for key, value in {'protocol': '0', 'subclass': '0', 'report_length': str(REPORT_BYTES), 'report_desc': REPORT}.items():
            put('functions/hid.usb0/' + key, value)
        (GADGET / 'configs/c.1/hid.usb0').symlink_to(GADGET / 'functions/hid.usb0')
        put('UDC', UDC)
        # usbipd has no listen-address option. Block this IPv4 fixture port on
        # every non-loopback interface before starting it; IPv6 is disabled.
        run('iptables', '-I', 'INPUT', '1', '!', '-i', 'lo', '-p', 'tcp', '--dport', PORT, '-j', 'REJECT')
        state['firewall'] = True
        save()
        with (root / 'usbipd.log').open('w') as log:
            server = subprocess.Popen([tool('usbipd'), '-4', '-e', '--tcp-port', str(PORT)], stdout=log, stderr=log, start_new_session=True)
        state['processes'].append(server.pid)
        save()
        occupied = {line.split()[PORT_COLUMN] for line in (CONTROLLER / 'status').read_text().splitlines()[1:] if line.split()[STATE_COLUMN] != EMPTY_PORT_STATE}
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                run(tool('usbip'), '--tcp-port', PORT, 'attach', '-r', '127.0.0.1', '-b', UDC)
                break
            except subprocess.CalledProcessError:
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(POLL)
        attached = [line.split() for line in (CONTROLLER / 'status').read_text().splitlines()[1:]
                    if line.split()[STATE_COLUMN] != EMPTY_PORT_STATE and line.split()[PORT_COLUMN] not in occupied]
        if len(attached) != 1:
            raise RuntimeError('Fixture attachment was not uniquely identified')
        state['port'] = int(attached[0][PORT_COLUMN])
        state['kernel_device'] = attached[0][DEVICE_COLUMN]
        save()
        while not devices():
            if time.monotonic() >= deadline:
                raise TimeoutError('Loopback kernel fixture did not enumerate')
            time.sleep(POLL)
        device = devices()[0]
        busid = device.name
        state['busid'] = busid
        bus, address = (int((device / key).read_text()) for key in ('busnum', 'devnum'))
        node = Path(f'/dev/bus/usb/{bus:03}/{address:03}')
        os.chown(node, uid, -1)
        state['registry'] = device.stat().st_ino
        save()
        with (root / 'gadget-echo.log').open('w') as log:
            echo = subprocess.Popen([sys.executable, __file__, 'echo', str(root)], stdout=log, stderr=log, start_new_session=True)
        state['processes'].append(echo.pid)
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
    for pid in reversed(state['processes']):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    if state.get('port') is not None:
        rows = [line.split() for line in (CONTROLLER / 'status').read_text().splitlines()[1:]]
        current = next((row for row in rows if int(row[PORT_COLUMN]) == state['port']), None)
        if current and current[STATE_COLUMN] != EMPTY_PORT_STATE:
            if current[DEVICE_COLUMN] != state['kernel_device']:
                raise RuntimeError('Fixture port was reused; refusing to detach it')
            run(tool('usbip'), 'detach', '-p', state['port'])
    if state.get('gadget') and GADGET.exists():
        (GADGET / 'UDC').write_text('\n')
        link = GADGET / 'configs/c.1/hid.usb0'
        if link.is_symlink():
            link.unlink()
        for suffix in ('functions/hid.usb0', 'configs/c.1', 'strings/0x409'):
            path = GADGET / suffix
            if path.exists():
                path.rmdir()
        GADGET.rmdir()
    if 'attach' in state:
        uid, gid, mode = state['attach']
        os.chown(CONTROLLER / 'attach', uid, gid)
        os.chmod(CONTROLLER / 'attach', mode)
    if state.get('firewall'):
        run('iptables', '-D', 'INPUT', '!', '-i', 'lo', '-p', 'tcp', '--dport', PORT, '-j', 'REJECT')
    state_file.unlink()


def echo(root):
    fd = os.open('/dev/hidg0', os.O_RDWR | os.O_NONBLOCK)
    deadline = time.monotonic() + LIFETIME
    report = INITIAL
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], POLL)
            if readable:
                try:
                    received = os.read(fd, REPORT_BYTES)
                except BlockingIOError:
                    # Readiness is a hint: reconfiguration can drain the gadget
                    # queue before this nonblocking read. Keep the last report.
                    pass
                else:
                    if len(received) != REPORT_BYTES:
                        raise RuntimeError('Unexpected gadget report width')
                    report = received
            try:
                os.write(fd, report)
            except BlockingIOError:
                pass
    finally:
        os.close(fd)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['create', 'cleanup', 'echo'])
    parser.add_argument('root', type=Path)
    parser.add_argument('--uid', type=int, default=os.getuid())
    args = parser.parse_args()
    if args.mode == 'create':
        print(json.dumps(create(args.root, args.uid)))
    else:
        globals()[args.mode](args.root)
