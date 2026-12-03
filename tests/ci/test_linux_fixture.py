"""Gadget readiness races must not terminate the native test peripheral."""
import errno
from pathlib import Path
import unittest
from unittest.mock import call, patch

import linux_fixture

TEST_FD = 7
FIRST_REPORT = bytes.fromhex('10 21 32 43 54 65 76 87')
NEXT_REPORT = bytes.fromhex('ff ee dd cc bb aa 99 88')


class GadgetEchoTests(unittest.TestCase):
    def test_readiness_race_preserves_report_and_allows_later_echo(self):
        with patch('linux_fixture.os.open', return_value=TEST_FD), \
                patch('linux_fixture.os.close') as close, \
                patch('linux_fixture.time.monotonic', side_effect=[0, 0, 0, 0, linux_fixture.LIFETIME]), \
                patch('linux_fixture.select.select', return_value=([TEST_FD], [], [])), \
                patch('linux_fixture.os.read', side_effect=[
                    FIRST_REPORT, BlockingIOError(errno.EAGAIN, 'queue drained'), NEXT_REPORT]), \
                patch('linux_fixture.os.write') as write:
            linux_fixture.echo(Path('unused'))
        self.assertEqual(write.call_args_list, [call(TEST_FD, FIRST_REPORT),
                                              call(TEST_FD, FIRST_REPORT), call(TEST_FD, NEXT_REPORT)])
        close.assert_called_once_with(TEST_FD)

    def test_invalid_report_and_real_io_failure_still_fail_and_close(self):
        for outcome, expected in [(b'short', RuntimeError), (OSError(errno.EIO, 'device failed'), OSError)]:
            with self.subTest(outcome=outcome), \
                    patch('linux_fixture.os.open', return_value=TEST_FD), \
                    patch('linux_fixture.os.close') as close, \
                    patch('linux_fixture.time.monotonic', return_value=0), \
                    patch('linux_fixture.select.select', return_value=([TEST_FD], [], [])), \
                    patch('linux_fixture.os.read', side_effect=[outcome]), \
                    patch('linux_fixture.os.write') as write:
                with self.assertRaises(expected):
                    linux_fixture.echo(Path('unused'))
                write.assert_not_called()
                close.assert_called_once_with(TEST_FD)


if __name__ == '__main__':
    unittest.main()
