"""Regression checks for native teardown reporting, without USB hardware."""
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from native_host import COMMAND_SECONDS, NativeHost

SHUTDOWN_ASSERTION = "native_macos_exporter_shutdown_completed"


class NativeHostCleanupTests(unittest.TestCase):
    def setUp(self):
        self.host = NativeHost(Path("unused-test-root"), "127.0.0.1", "127.0.0.1")
        self.host.command = Mock()
        self.exporter = Mock(returncode=None)
        self.exporter.poll.side_effect = lambda: self.exporter.returncode
        self.exporter.wait.side_effect = self.finish_exporter
        self.host.exporter = self.exporter
        self.host.processes.append(self.exporter)
        self.log = io.StringIO()
        self.host.logs.append(self.log)
        kill_patch = patch("native_host.subprocess.run")
        self.kill = kill_patch.start()
        self.addCleanup(kill_patch.stop)

    def finish_exporter(self, **_kwargs):
        self.exporter.returncode = 0
        return 0

    def test_managed_shutdown_is_confirmed_only_once(self):
        self.host.close()
        self.host.close()

        self.assertEqual(self.host.assertions, [SHUTDOWN_ASSERTION])
        self.host.command.assert_called_once_with("manage", self.host.management, "shutdown")
        self.exporter.wait.assert_called_once_with(timeout=COMMAND_SECONDS)
        self.kill.assert_not_called()
        self.assertTrue(self.log.closed)

    def test_prior_exit_never_passes_even_when_exit_code_is_zero(self):
        for exit_code in (0, 1):
            with self.subTest(exit_code=exit_code):
                self.exporter.returncode = exit_code
                # A second cleanup must not erase the original teardown failure.
                for _ in range(2):
                    with self.assertRaisesRegex(RuntimeError, "exited before managed shutdown"):
                        self.host.close()
                self.assertNotIn(SHUTDOWN_ASSERTION, self.host.assertions)
                self.assertTrue(self.log.closed)
        self.host.command.assert_not_called()

    def test_nonzero_managed_shutdown_does_not_confirm_teardown(self):
        def fail_shutdown(**_kwargs):
            self.exporter.returncode = 1
            return 1

        self.exporter.wait.side_effect = fail_shutdown
        with self.assertRaisesRegex(RuntimeError, "did not shut down cleanly"):
            self.host.close()
        self.assertNotIn(SHUTDOWN_ASSERTION, self.host.assertions)
        self.assertTrue(self.log.closed)

    def test_failed_shutdown_command_still_cleans_up_but_does_not_pass(self):
        self.host.command.side_effect = RuntimeError("management command failed")
        with self.assertRaisesRegex(RuntimeError, "management command failed"):
            self.host.close()
        self.kill.assert_called_once_with(
            ["sudo", "kill", str(self.exporter.pid)], check=False, timeout=COMMAND_SECONDS)
        self.assertNotIn(SHUTDOWN_ASSERTION, self.host.assertions)
        self.assertTrue(self.log.closed)

    def test_shutdown_timeout_still_cleans_up_but_does_not_pass(self):
        def timeout_then_finish(**kwargs):
            self.exporter.wait.side_effect = self.finish_exporter
            raise subprocess.TimeoutExpired("exporter", kwargs["timeout"])

        self.exporter.wait.side_effect = timeout_then_finish
        with self.assertRaises(subprocess.TimeoutExpired):
            self.host.close()
        self.kill.assert_called_once()
        self.assertNotIn(SHUTDOWN_ASSERTION, self.host.assertions)
        self.assertTrue(self.log.closed)

    def test_cleanup_before_exporter_start_does_not_claim_shutdown(self):
        self.host.exporter = None
        self.host.processes.clear()
        self.host.close()
        self.host.close()
        self.assertNotIn(SHUTDOWN_ASSERTION, self.host.assertions)
        self.host.command.assert_not_called()
        self.assertTrue(self.log.closed)


if __name__ == "__main__":
    unittest.main()
