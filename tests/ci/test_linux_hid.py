"""Feature-report assertions reject false positives and incomplete native I/O."""
import sys
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import Mock, patch

from hid_reports import INITIAL, FEATURE_OUTPUT, REPORT_WITH_ID_BYTES
from linux_hid import Feature, feature_read, feature_write

TEST_FD = 7


class FeatureTests(TestCase):
    def test_read_uses_feature_ioctl_and_checks_returned_report_bytes(self):
        def ioctl(fd, command, buffer, mutable):
            self.assertEqual((fd, command, mutable), (TEST_FD, Feature.GET, True))
            self.assertEqual(buffer[0], 0)
            buffer[:] = b'\0' + INITIAL
            return len(buffer)
        with patch.dict(sys.modules, {'fcntl': SimpleNamespace(ioctl=ioctl)}):
            feature_read(TEST_FD, INITIAL)

    def test_zero_wrong_or_truncated_feature_responses_fail(self):
        for payload, count in [(bytes(REPORT_WITH_ID_BYTES), REPORT_WITH_ID_BYTES),
                               (b'\0' + FEATURE_OUTPUT, REPORT_WITH_ID_BYTES),
                               (b'\0' + INITIAL, REPORT_WITH_ID_BYTES - 1)]:
            def ioctl(fd, command, buffer, mutable):
                buffer[:] = payload
                return count
            with self.subTest(payload=payload, count=count), \
                    patch.dict(sys.modules, {'fcntl': SimpleNamespace(ioctl=ioctl)}):
                with self.assertRaisesRegex(RuntimeError, 'feature input payload'):
                    feature_read(TEST_FD, INITIAL)

    def test_write_supplies_report_id_and_requires_complete_transfer(self):
        ioctl = Mock(return_value=REPORT_WITH_ID_BYTES)
        with patch.dict(sys.modules, {'fcntl': SimpleNamespace(ioctl=ioctl)}):
            feature_write(TEST_FD, FEATURE_OUTPUT)
            ioctl.assert_called_once_with(TEST_FD, Feature.SET, bytearray(b'\0' + FEATURE_OUTPUT), True)
            ioctl.return_value -= 1
            with self.assertRaisesRegex(RuntimeError, 'Incomplete native feature'):
                feature_write(TEST_FD, FEATURE_OUTPUT)


if __name__ == '__main__':
    main()
