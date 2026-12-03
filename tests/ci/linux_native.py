"""Real Linux SDK exporter and kernel HID importer integration."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from native_host import NativeHost, COMMAND_SECONDS, DATA_PORT, CONTROL_PORT

TIMEOUT = 45
POLL = .1
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', 'target')).resolve() / 'debug'
ROOT = Path(__file__).resolve().parent
BUDGET_RETIRED = 'Native detach confirmed; remaining budget: Usage { bytes: 0, requests: 0 }'
REQUIRED = frozenset({
    'fresh_identities_paired_in_both_real_hosts',
    'real_linux_importer_attached_over_knightbus_tls',
    'linux_hid_vid_pid_enumerated',
    'linux_interrupt_input_payload_exact',
    'linux_control_input_payload_exact',
    'linux_control_output_echo_exact',
    'linux_interrupt_round_trip_payload_exact',
    'linux_hid_device_removed_after_detach',
    'native_linux_importer_budget_zero_after_detach',
})


def usb_device_path(hid):
    """Exclude the physical source device, never its parent USB root hub."""
    return next((p for p in hid.resolve().parents if (p / 'idVendor').exists()), None)


class LinuxHost(NativeHost):
    def __init__(self, root, listen_host, advertised_host):
        super().__init__(root, listen_host, advertised_host)
        self.executable = TARGET / 'knightbus'
        self.fixture_created = False
        self.fixture = None

    def command(self, *args):
        return subprocess.check_output([str(self.executable), *map(str, args)], text=True,
                                       stderr=subprocess.PIPE, timeout=COMMAND_SECONDS).strip()

    def start(self):
        subprocess.run(['sudo', sys.executable, str(ROOT / 'linux_fixture.py'), 'create',
                        str(self.root), '--uid', str(os.getuid())], check=True, timeout=TIMEOUT * 2)
        self.fixture_created = True
        self.fixture = json.loads((self.root / 'fixture-state.json').read_text())
        self.registry = self.fixture['registry']
        self.bus = f'kb-{self.registry:016x}'
        inspection = self.command('local-inspect', self.registry)
        (self.root / 'inspection.txt').write_text(inspection)
        self.assertions += ['real_linux_exporter_enumerates_native_usb_fixture',
                            'real_linux_exporter_reads_native_descriptors']
        fingerprint = self.command('identity', self.state)
        return {'mode': 'native-usb-e2e', 'fingerprint': fingerprint,
                'certificate': base64.b64encode((self.state / 'certificate.der').read_bytes()).decode()}

    def enroll(self, enrollment):
        if self.exporter is not None:
            raise RuntimeError('Only one importer enrollment is allowed')
        certificate = self.root / 'importer.der'
        certificate.write_bytes(base64.b64decode(enrollment['certificate'], validate=True))
        fingerprint = enrollment['fingerprint']
        self.command('pair', self.state, certificate, fingerprint)
        self.management.parent.mkdir(mode=0o700)
        config = self.root / 'exporter.conf'
        config.write_text(f'role=exporter\nstate={self.state}\nusb={self.listen_host}:{DATA_PORT}\n'
                          f'control={self.listen_host}:{CONTROL_PORT}\nregistry={self.registry}\n'
                          f'capture=true\ngrant={fingerprint}\n')
        self.exporter = self.launch('exporter.log', [str(TARGET / 'knightbusd'), str(config), str(self.management)])
        deadline = time.monotonic() + COMMAND_SECONDS
        while time.monotonic() < deadline:
            if self.exporter.poll() is not None:
                raise RuntimeError('Linux exporter exited: ' + (self.root / 'exporter.log').read_text())
            if self.management.exists():
                self.command('manage', self.management, 'list')
                return {'data': f'{self.advertised_host}:{DATA_PORT}',
                        'control': f'{self.advertised_host}:{CONTROL_PORT}', 'bus': self.bus}
            time.sleep(POLL)
        raise TimeoutError('Linux exporter did not start')

    def close(self):
        try:
            if self.exporter is not None and not self.shutdown_confirmed:
                if self.exporter.poll() is not None:
                    raise RuntimeError('Linux exporter exited before managed shutdown')
                self.command('manage', self.management, 'shutdown')
                self.exporter.wait(timeout=COMMAND_SECONDS)
                if self.exporter.returncode:
                    raise RuntimeError('Linux exporter shutdown failed')
                self.shutdown_confirmed = True
                interface = Path('/sys/bus/usb/devices') / (self.fixture['busid'] + ':1.0/driver')
                if interface.resolve().name != 'usbhid':
                    raise RuntimeError('Linux exporter did not restore the original HID driver')
                self.assertions += ['native_linux_exporter_shutdown_completed', 'linux_local_driver_restored']
        finally:
            if self.exporter is not None and self.exporter.poll() is None:
                self.exporter.terminate()
                self.exporter.wait(timeout=COMMAND_SECONDS)
            if self.fixture_created:
                subprocess.run(['sudo', sys.executable, str(ROOT / 'linux_fixture.py'), 'cleanup', str(self.root)],
                               check=True, timeout=TIMEOUT)
                self.fixture_created = False
            for log in self.logs:
                log.close()


def importer(root, config, enroll):
    executable = TARGET / 'knightbus-native-linux-test'
    state, stop = root / 'identity', root / 'stop'
    checks = []
    process = None
    attach = Path('/sys/devices/platform/vhci_hcd.0/attach')
    subprocess.run(['sudo', 'modprobe', 'vhci_hcd'], check=True, timeout=TIMEOUT)
    owner = attach.stat().st_uid
    try:
        subprocess.run(['sudo', 'chown', str(os.getuid()), str(attach)], check=True, timeout=TIMEOUT)
        fingerprint = subprocess.check_output([executable, 'identity', state], text=True, timeout=TIMEOUT).strip()
        certificate = root / 'exporter.der'
        certificate.write_bytes(base64.b64decode(config['certificate'], validate=True))
        subprocess.run([executable, 'pair', state, certificate, config['fingerprint']], check=True, timeout=TIMEOUT)
        remote = enroll({'fingerprint': fingerprint,
                         'certificate': base64.b64encode((state / 'certificate.der').read_bytes()).decode()})
        checks.append('fresh_identities_paired_in_both_real_hosts')
        excluded = root / 'existing-hid.json'
        existing = []
        for hid in Path('/sys/class/hidraw').glob('hidraw*'):
            device = usb_device_path(hid)
            if device is not None:
                existing.append(str(device))
        excluded.write_text(json.dumps(existing))
        with (root / 'importer.log').open('w') as log:
            process = subprocess.Popen([executable, remote['data'], remote['control'], state,
                                        config['fingerprint'], remote['bus'], stop], stdout=log, stderr=log)
        oracle = root / 'linux-hid-result.json'
        subprocess.run(['sudo', sys.executable, str(ROOT / 'linux_hid.py'), 'exercise', str(oracle), '--excluded', str(excluded)],
                       check=True, timeout=TIMEOUT * 2)
        checks += ['real_linux_importer_attached_over_knightbus_tls', *json.loads(oracle.read_text())['assertions']]
        stop.write_text('stop')
        process.wait(timeout=TIMEOUT)
        if process.returncode or BUDGET_RETIRED not in (root / 'importer.log').read_text():
            raise RuntimeError('Linux importer did not retire cleanly: ' + (root / 'importer.log').read_text())
        subprocess.run(['sudo', sys.executable, str(ROOT / 'linux_hid.py'), 'removed', str(oracle)],
                       check=True, timeout=TIMEOUT)
        checks += ['linux_hid_device_removed_after_detach', 'native_linux_importer_budget_zero_after_detach']
        return {'passed': True, 'assertions': checks}
    finally:
        if process is not None and process.poll() is None:
            stop.write_text('stop')
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=TIMEOUT)
        subprocess.run(['sudo', 'chown', str(owner), str(attach)], check=True, timeout=TIMEOUT)
