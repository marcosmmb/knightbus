"""Native Linux hidraw application oracle, restricted to the virtual CI device."""
import argparse
import json
from enum import IntEnum
import os
from pathlib import Path
import select
import time

from hid_reports import INITIAL, FEATURE_OUTPUT, INTERRUPT_OUTPUT as OUTPUT, REPORT_BYTES, REPORT_ID, REPORT_WITH_ID_BYTES
from linux_ioctl import Direction, request

TIMEOUT = 30
POLL = .05


class Feature(IntEnum):
    SET = request(Direction.READ_WRITE, 'H', 0x06, REPORT_WITH_ID_BYTES)
    GET = request(Direction.READ_WRITE, 'H', 0x07, REPORT_WITH_ID_BYTES)


def feature_read(fd, expected):
    import fcntl
    report = bytearray([REPORT_ID]) + bytearray(REPORT_BYTES)
    count = fcntl.ioctl(fd, Feature.GET, report, True)
    if count != REPORT_WITH_ID_BYTES or report != bytes([REPORT_ID]) + expected:
        raise RuntimeError('Native feature input payload did not match')


def feature_write(fd, payload):
    import fcntl
    report = bytearray([REPORT_ID]) + bytearray(payload)
    if fcntl.ioctl(fd, Feature.SET, report, True) != REPORT_WITH_ID_BYTES:
        raise RuntimeError('Incomplete native feature output report')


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
        feature_read(fd, INITIAL)
        read_exact(fd, INITIAL)
        feature_write(fd, FEATURE_OUTPUT)
        feature_read(fd, FEATURE_OUTPUT)
        if os.write(fd, bytes([REPORT_ID]) + OUTPUT) != REPORT_WITH_ID_BYTES:
            raise RuntimeError('Incomplete HID output report')
        read_exact(fd, OUTPUT)
        output.write_text(json.dumps({'device': identity, 'assertions': ['linux_hid_vid_pid_enumerated', 'linux_control_input_payload_exact',
                                      'linux_control_output_echo_exact', 'linux_interrupt_input_payload_exact',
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
