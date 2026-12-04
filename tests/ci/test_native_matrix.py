"""Pair isolation and required native evidence cannot silently lose coverage."""
import unittest
import tempfile
import json
from linux_fixture import cleanup
from pathlib import Path
from linux_native import usb_device_path
from unittest.mock import patch
from hosted_native import pair, required_checks, WINDOWS_REQUIRED, PAIRS
from coordination import authorization


class NativeMatrixTests(unittest.TestCase):
    def environment(self, pair):
        return {'KNIGHTBUS_NATIVE_TEST_SEED': 'a' * 64, 'GITHUB_REPOSITORY': 'owner/repo',
                'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1', 'NATIVE_PAIR': pair}

    def test_pairs_have_distinct_coordination_credentials(self):
        pairs = PAIRS
        self.assertEqual(len({authorization(self.environment(p)) for p in pairs}), len(pairs))

    def test_mac_windows_keeps_all_existing_assertions(self):
        self.assertEqual(required_checks('mac-windows'), WINDOWS_REQUIRED)

    def test_linux_windows_requires_the_same_control_checks_as_mac_windows(self):
        self.assertEqual(required_checks('linux-windows'), WINDOWS_REQUIRED)

    def test_windows_exporter_requires_all_windows_importer_checks(self):
        self.assertEqual(required_checks('windows-windows'), WINDOWS_REQUIRED)

    def test_linux_pairs_require_roundtrip_and_native_retirement(self):
        for selected in ['mac-linux', 'linux-linux', 'windows-linux']:
            checks = required_checks(selected)
            self.assertIn('linux_interrupt_round_trip_payload_exact', checks)
            self.assertIn('linux_control_input_payload_exact', checks)
            self.assertIn('linux_control_output_echo_exact', checks)
            self.assertIn('native_linux_importer_budget_zero_after_detach', checks)
            self.assertIn('linux_hid_device_removed_after_detach', checks)

    def test_every_exporter_requires_mac_control_interrupt_and_retirement(self):
        for selected in ['mac-mac', 'linux-mac', 'windows-mac']:
            checks = required_checks(selected)
            self.assertIn('macos_control_input_payload_exact', checks)
            self.assertIn('macos_control_output_echo_exact', checks)
            self.assertIn('macos_interrupt_round_trip_payload_exact', checks)
            self.assertIn('macos_hid_device_removed_after_detach', checks)
            self.assertIn('native_macos_importer_budget_zero_after_detach', checks)

    def test_source_exclusion_does_not_exclude_an_entire_root_hub(self):
        with tempfile.TemporaryDirectory() as temporary:
            hub = Path(temporary) / 'usb4'
            source = hub / '4-1'
            # Only ancestry matters; avoid ':' so this regression also runs on Windows.
            hid = source / 'interface-0' / 'hidraw0'
            hid.mkdir(parents=True)
            (hub / 'idVendor').write_text('1d6b')
            (source / 'idVendor').write_text('1209')
            self.assertEqual(usb_device_path(hid), source.resolve())

    def test_fixture_cleanup_never_terminates_a_reused_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'fixture-state.json'
            state.write_text(json.dumps({'processes': [{'pid': 1234, 'started': '10'}]}))
            with patch('linux_fixture.process_identity', return_value='11'), patch('linux_fixture.os.kill') as kill:
                with self.assertRaisesRegex(RuntimeError, 'PID was reused'):
                    cleanup(root)
                kill.assert_not_called()
            self.assertTrue(state.exists())

    def test_unknown_pair_is_rejected_everywhere(self):
        with patch.dict('os.environ', {'NATIVE_PAIR': 'unknown'}):
            with self.assertRaises(ValueError):
                pair()
        with self.assertRaises(ValueError):
            required_checks('unknown')
        with self.assertRaises(ValueError):
            authorization(self.environment('unknown'))


if __name__ == '__main__':
    unittest.main()
