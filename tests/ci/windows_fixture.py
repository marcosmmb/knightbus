"""Drive an OS-visible UDE peripheral; all capture is done by the real exporter."""
import argparse
import json
import os
import shutil
from pathlib import Path
import subprocess
import time

from hid_device import DEVICE, CONFIGURATION, HidDevice
from hid_reports import REPORT_BYTES

POLL_SECONDS = .01
PIPE_STALL = -32


class Control:
    def __init__(self, payload):
        self.payload = payload
        self.data = b''
        self.status = 0

    def configure(self, value):
        pass

    def write_control(self, data):
        self.data = data

    def read_control(self, length):
        if len(self.payload) != length:
            raise ValueError('Unexpected control payload length')
        return self.payload

    def stall(self):
        self.status = PIPE_STALL


def run(root):
    root.mkdir(parents=True, exist_ok=True)
    device, config, stop = root / 'device.bin', root / 'config.bin', root / 'fixture-stop'
    device.write_bytes(DEVICE)
    config.write_bytes(CONFIGURATION)
    executable = Path(os.environ.get('CARGO_TARGET_DIR', 'target')).resolve() / 'debug/knightbus-native-windows-test.exe'
    staged = root / executable.name
    shutil.copy2(executable, staged)
    executable = staged
    hid = HidDevice()
    with (root / 'fixture-native.log').open('w') as log:
        process = subprocess.Popen([executable, "fixture", device, config, stop], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=log, text=True, bufsize=1)
        try:
            for line in process.stdout:
                request = json.loads(line)
                control = Control(bytes(request['payload']) if not request['input'] else b'')
                if request['endpoint'] == 0:
                    hid.control(bytes(request['setup']), control)
                elif request['endpoint'] == 1 and request['input']:
                    control.data = hid.report[:request['length']]
                    time.sleep(POLL_SECONDS)
                elif request['endpoint'] == 1 and request['length'] == REPORT_BYTES:
                    hid.accept(control.payload)
                else:
                    control.stall()
                process.stdin.write(json.dumps({'status': control.status, 'data': list(control.data)}) + '\n')
                process.stdin.flush()
            if process.wait() != 0:
                raise RuntimeError('Native peripheral failed; see fixture-native.log')
        finally:
            if process.poll() is None:
                stop.write_text('stop')
                process.terminate()
                process.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    run(parser.parse_args().root)
