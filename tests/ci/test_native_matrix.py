"""Pair isolation and required native evidence cannot silently lose coverage."""
import unittest
import tempfile
import json
from linux_fixture import cleanup
from pathlib import Path
from linux_native import usb_device_path
from unittest.mock import patch
from hosted_native import pair, required_checks, WINDOWS_REQUIRED
from coordination import authorization


class NativeMatrixTests(unittest.TestCase):
    def environment(self, pair):
        return {'KNIGHTBUS_NATIVE_TEST_SEED': 'a' * 64, 'GITHUB_REPOSITORY': 'owner/repo',
                'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1', 'NATIVE_PAIR': pair}

    def test_pairs_have_distinct_coordination_credentials(self):
        pairs = ['mac-windows', 'mac-linux', 'linux-windows', 'linux-linux']
        self.assertEqual(len({authorization(self.environment(p)) for p in pairs}), len(pairs))

    def test_mac_windows_keeps_all_existing_assertions(self):
        self.assertEqual(required_checks('mac-windows'), WINDOWS_REQUIRED)

    def test_kernel_fixture_excludes_only_unsupported_feature_echo(self):
        self.assertEqual(WINDOWS_REQUIRED - required_checks('linux-windows'),
                         {'windows_control_input_payload_exact', 'windows_control_output_echo_exact'})

    def test_linux_pairs_require_roundtrip_and_native_retirement(self):
        for selected in ['mac-linux', 'linux-linux']:
            checks = required_checks(selected)
            self.assertIn('linux_interrupt_round_trip_payload_exact', checks)
            self.assertIn('native_linux_importer_budget_zero_after_detach', checks)
            self.assertIn('linux_hid_device_removed_after_detach', checks)

    def test_source_exclusion_does_not_exclude_an_entire_root_hub(self):
        with tempfile.TemporaryDirectory() as temporary:
            hub = Path(temporary) / 'usb4'
            source = hub / '4-1'
            hid = source / '4-1:1.0' / 'hidraw0'
            hid.mkdir(parents=True)
            (hub / 'idVendor').write_text('1d6b')
            (source / 'idVendor').write_text('1209')
            self.assertEqual(usb_device_path(hid), source.resolve())

    def test_fixture_cleanup_never_detaches_a_reused_kernel_port(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'fixture-state.json').write_text(json.dumps({
                'processes': [], 'port': 0, 'kernel_device': '00010001'}))
            (root / 'status').write_text('hub port sta spd dev sockfd local_busid\n'
                                       'hs 0000 006 003 00020002 000000 4-1\n')
            with patch('linux_fixture.CONTROLLER', root), patch('linux_fixture.run') as command:
                with self.assertRaisesRegex(RuntimeError, 'port was reused'):
                    cleanup(root)
                command.assert_not_called()
            self.assertTrue((root / 'fixture-state.json').exists())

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
