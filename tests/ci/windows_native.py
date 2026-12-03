"""Real Windows exporter, captured UDE peripheral, and native restoration checks."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

from native_host import NativeHost, COMMAND_SECONDS, DATA_PORT, CONTROL_PORT, DISCOVERY_SECONDS

ROOT = Path(__file__).resolve().parent
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', 'target')).resolve() / 'debug'
POLL_SECONDS = .2
EXPORTER_RETIRED = 'Native exporter retired; budget=Usage { bytes: 0, requests: 0 }'


class WindowsHost(NativeHost):
    def __init__(self, root, listen_host, advertised_host):
        super().__init__(root, listen_host, advertised_host)
        self.executable = TARGET / 'knightbus-native-windows-test.exe'
        self.management = Path('\\\\.\\pipe\\knightbus-ci-' + uuid.uuid4().hex)
        self.fixture = None
        self.fixture_root = self.root / 'peripheral'

    def command(self, *args):
        result = subprocess.run([self.executable, *map(str, args)], capture_output=True,
                                text=True, timeout=COMMAND_SECONDS)
        if result.returncode:
            raise RuntimeError(f'Windows native {args[0]} failed: {result.stderr}')
        return result.stdout.strip()

    def start(self):
        self.fixture = self.launch('fixture.log', [sys.executable, str(ROOT / 'windows_fixture.py'), str(self.fixture_root)])
        deadline = time.monotonic() + DISCOVERY_SECONDS
        while time.monotonic() < deadline:
            devices = json.loads(self.command('list'))
            matches = [d for d in devices if d['vendor'] == 0x1209 and d['product'] == 0x4b01]
            if len(matches) > 1:
                raise RuntimeError('Ambiguous Windows USB fixture')
            if matches:
                self.registry = matches[0]['registry']
                self.bus = f'kb-{self.registry:016x}'
                break
            if self.fixture.poll() is not None:
                raise RuntimeError('Windows USB peripheral exited: ' + (self.root / 'fixture.log').read_text())
            time.sleep(POLL_SECONDS)
        else:
            raise TimeoutError('Windows exporter did not enumerate the USB peripheral')
        (self.root / 'inspection.txt').write_text(self.command('inspect', self.registry))
        self.assertions += ['real_windows_exporter_enumerates_native_usb_fixture',
                            'real_windows_exporter_reads_native_descriptors']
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
        self.exporter = self.launch('exporter.log', [str(self.executable), 'exporter', str(self.registry),
            f'{self.listen_host}:{DATA_PORT}', f'{self.listen_host}:{CONTROL_PORT}', str(self.state), fingerprint, str(self.management)])
        deadline = time.monotonic() + COMMAND_SECONDS
        while time.monotonic() < deadline:
            if self.exporter.poll() is not None:
                raise RuntimeError('Windows exporter exited: ' + (self.root / 'exporter.log').read_text())
            if 'usb=' in (self.root / 'exporter.log').read_text():
                return {'data': f'{self.advertised_host}:{DATA_PORT}',
                        'control': f'{self.advertised_host}:{CONTROL_PORT}', 'bus': self.bus}
            time.sleep(POLL_SECONDS)
        raise TimeoutError('Windows exporter did not start')

    def restored(self):
        # Prove the device is usable by Windows HID again, not merely in inventory.
        path = str(ROOT / 'hid-reader.cs').replace("'", "''")
        script = (f"$ErrorActionPreference='Stop'; Add-Type -Path '{path}'; "
                  f"$end=(Get-Date).AddSeconds({DISCOVERY_SECONDS}); "
                  "while (-not [KnightBusHidOracle]::PresentInWindows()) { "
                  "if ((Get-Date) -gt $end) { throw 'Local HID driver was not restored' }; "
                  "Start-Sleep -Milliseconds 200 }")
        subprocess.run(['powershell.exe', '-NoProfile', '-EncodedCommand',
                        base64.b64encode(script.encode('utf-16le')).decode()], check=True,
                       timeout=DISCOVERY_SECONDS + COMMAND_SECONDS)

    def close(self):
        try:
            if self.exporter is not None and not self.shutdown_confirmed:
                if self.exporter.poll() is not None:
                    raise RuntimeError('Windows exporter exited before managed shutdown')
                self.command('manage', self.management, 'shutdown')
                self.exporter.wait(timeout=COMMAND_SECONDS)
                if self.exporter.returncode or EXPORTER_RETIRED not in (self.root / 'exporter.log').read_text():
                    raise RuntimeError('Windows exporter did not retire native ownership and credits')
                self.restored()
                self.assertions += ['native_windows_exporter_budget_zero_after_shutdown', 'windows_local_hid_driver_restored']
                self.shutdown_confirmed = True
        finally:
            if self.exporter is not None and self.exporter.poll() is None:
                self.exporter.terminate()
                self.exporter.wait(timeout=COMMAND_SECONDS)
            if self.fixture is not None and self.fixture.poll() is None:
                (self.fixture_root / 'fixture-stop').write_text('stop')
                self.fixture.wait(timeout=COMMAND_SECONDS)
                if self.fixture.returncode:
                    raise RuntimeError('Windows fixture did not detach cleanly')
            for log in self.logs:
                log.close()


def firewall(enable):
    """Restrict hosted exporter listeners to this job's overlay interface."""
    import ipaddress
    from hosted_native import HTTP_PORT
    from coordination import TAILNET
    name = 'KnightBus native exporter CI'
    if enable:
        address = ipaddress.ip_address(os.environ['TAILSCALE_IP'])
        if address not in TAILNET:
            raise ValueError('Expected an overlay address')
        command = (f"New-NetFirewallRule -DisplayName '{name}' -Direction Inbound -Action Allow "
                   f"-Protocol TCP -LocalPort {HTTP_PORT},{DATA_PORT},{CONTROL_PORT} "
                   f"-LocalAddress {address} -RemoteAddress {TAILNET} | Out-Null")
    else:
        command = f"Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
    subprocess.run(['powershell.exe', '-NoProfile', '-Command', "$ErrorActionPreference='Stop'; " + command],
                   check=True, timeout=COMMAND_SECONDS)
