"""Real macOS virtual-controller and native HID application integration."""
import base64
import json
import os
from pathlib import Path
import subprocess

TIMEOUT = 45
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', 'target')).resolve() / 'debug'
BUDGET_RETIRED = 'Native detach confirmed; remaining budget: Usage { bytes: 0, requests: 0 }'
REQUIRED = frozenset({
    'fresh_identities_paired_in_both_real_hosts',
    'real_macos_importer_attached_over_knightbus_tls',
    'macos_hid_vid_pid_enumerated',
    'macos_interrupt_input_payload_exact',
    'macos_control_input_payload_exact',
    'macos_control_output_echo_exact',
    'macos_interrupt_round_trip_payload_exact',
    'macos_hid_device_removed_after_detach',
    'native_macos_importer_budget_zero_after_detach',
})


def importer(root, config, enroll):
    executable = TARGET / 'knightbus-native-macos-test'
    state, stop = root / 'identity', root / 'stop'
    checks = []
    process = None
    try:
        subprocess.run(['sudo', '/usr/bin/log', 'config', '--subsystem', 'org.knightbus.usb.import',
                        '--mode', 'level:debug'], check=True, timeout=TIMEOUT)
        fingerprint = subprocess.check_output(["sudo", str(executable), 'identity', state], text=True, timeout=TIMEOUT).strip()
        certificate = root / 'exporter.der'
        certificate.write_bytes(base64.b64decode(config['certificate'], validate=True))
        subprocess.run(["sudo", str(executable), 'pair', state, certificate, config['fingerprint']], check=True, timeout=TIMEOUT)
        remote = enroll({'fingerprint': fingerprint,
                         'certificate': base64.b64encode(subprocess.check_output(['sudo', 'cat', str(state / 'certificate.der')], timeout=TIMEOUT)).decode()})
        checks.append('fresh_identities_paired_in_both_real_hosts')
        excluded = root / 'existing-hid.json'
        oracle_exe = root / 'macos-hid'
        subprocess.run(['sudo', str(oracle_exe), 'list', str(excluded)], check=True, timeout=TIMEOUT)
        with (root / 'importer.log').open('w') as log:
            process = subprocess.Popen(["sudo", str(executable), remote['data'], remote['control'], state,
                                        config['fingerprint'], remote['bus'], stop], stdout=log, stderr=log)
        oracle = root / 'macos-hid-result.json'
        with (root / 'hid-oracle.log').open('w') as log:
            subprocess.run(['sudo', str(oracle_exe), 'exercise', str(oracle), str(excluded)],
                           check=True, timeout=TIMEOUT * 2, stdout=log, stderr=log)
        checks += ['real_macos_importer_attached_over_knightbus_tls', *json.loads(oracle.read_text())['assertions']]
        stop.write_text('stop')
        process.wait(timeout=TIMEOUT)
        if process.returncode or BUDGET_RETIRED not in (root / 'importer.log').read_text():
            raise RuntimeError('macOS importer did not retire cleanly: ' + (root / 'importer.log').read_text())
        subprocess.run(['sudo', str(oracle_exe), 'removed', str(oracle)],
                       check=True, timeout=TIMEOUT)
        checks += ['macos_hid_device_removed_after_detach', 'native_macos_importer_budget_zero_after_detach']
        return {'passed': True, 'assertions': checks}
    finally:
        if process is not None and process.poll() is None:
            stop.write_text('stop')
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=TIMEOUT)

        # Keep native API failures diagnosable without enabling production hooks.
        with (root / 'controller-system.log').open('w') as log:
            try:
                subprocess.run(['sudo', '/usr/bin/log', 'show', '--last', '2m', '--style', 'compact', '--debug', '--info',
                                '--predicate', 'process == "knightbus-native-macos-test"'],
                               stdout=log, stderr=log, timeout=TIMEOUT, check=False)
            except subprocess.TimeoutExpired:
                pass
        subprocess.run(['sudo', '/usr/bin/log', 'config', '--subsystem', 'org.knightbus.usb.import',
                        '--mode', 'level:default'], check=False, timeout=TIMEOUT)
