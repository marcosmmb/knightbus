"""Native Linux hidraw application oracle, restricted to the virtual CI device."""
import argparse
import json
import os
from pathlib import Path
import select
import time

TIMEOUT = 30
POLL = .05
REPORT_BYTES = 8
INITIAL = bytes.fromhex('4b 42 01 23 45 67 89 ab')
OUTPUT = bytes.fromhex('ff ee dd cc bb aa 99 88')


def devices():
    result = []
    for entry in Path('/sys/class/hidraw').glob('hidraw*'):
        if '00001209:00004B01' in (entry / 'device/uevent').read_text().upper():
            # The source gadget's HID driver is detached by the real exporter.
            result.append(entry)
    return result


def wait(predicate):
    deadline = time.monotonic() + TIMEOUT
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError('Native HID enumeration/removal timed out')
        time.sleep(POLL)


def read_exact(fd, expected):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if select.select([fd], [], [], POLL)[0] and os.read(fd, REPORT_BYTES) == expected:
            return
    raise TimeoutError('Native interrupt payload did not match')


def exercise(output, excluded):
    candidates = lambda: [p for p in devices() if not any(str(p.resolve()).startswith(prefix + '/') for prefix in excluded)]
    wait(lambda: len(candidates()) == 1)
    selected = candidates()[0]
    identity = str(selected.resolve())
    fd = os.open(Path('/dev') / selected.name, os.O_RDWR | os.O_NONBLOCK)
    try:
        read_exact(fd, INITIAL)
        if os.write(fd, b'\0' + OUTPUT) != REPORT_BYTES + 1:
            raise RuntimeError('Incomplete HID output report')
        read_exact(fd, OUTPUT)
        output.write_text(json.dumps({'device': identity, 'assertions': ['linux_hid_vid_pid_enumerated', 'linux_interrupt_input_payload_exact',
                                      'linux_interrupt_round_trip_payload_exact']}))
    finally:
        os.close(fd)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['exercise', 'removed'])
    parser.add_argument('output', type=Path)
    parser.add_argument('--excluded', type=Path)
    args = parser.parse_args()
    if args.mode == 'exercise':
        exercise(args.output, json.loads(args.excluded.read_text()) if args.excluded else [])
    else:
        # On same-host tests the source device is restored; verify disappearance
        # of the imported hidraw identity, not absence of every matching VID/PID.
        wait(lambda: not Path(json.loads(args.output.read_text())['device']).exists())
