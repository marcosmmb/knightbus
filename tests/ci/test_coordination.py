"""Real HTTP authorization and replay tests without native USB or tailnet access."""
import http.client
from http import HTTPStatus
import ipaddress
import json
import threading
import unittest
from unittest.mock import Mock

from coordination import Coordination, Server, MAX_BODY_BYTES, authorization


def credential(run="123", attempt="1"):
    return authorization({"KNIGHTBUS_NATIVE_TEST_SEED": "ab" * 32,
                          "GITHUB_REPOSITORY": "fixture/project",
                          "GITHUB_RUN_ID": run, "GITHUB_RUN_ATTEMPT": attempt})


class CoordinationTests(unittest.TestCase):
    def setUp(self):
        self.native = Mock(assertions=["native cleanup"])
        self.native.enroll.return_value = {"paired": True}
        self.coordination = Coordination(self.native, {"fixture": "configuration"}, credential(),
                                         {"device retired"}, ipaddress.ip_network("127.0.0.0/8"))
        self.server = Server(("127.0.0.1", 0), self.coordination.handler())
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, path, body=None, token=None, raw=None, headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        headers = dict(headers or {})
        if token: headers["Authorization"] = token
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        connection.request("POST" if data is not None else "GET", path, data, headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def test_missing_wrong_run_and_wrong_attempt_cannot_read_or_mutate(self):
        for token in (None, "Bearer wrong", credential(run="124"), credential(attempt="2")):
            for path, body in (("/config", None), ("/enroll", {}), ("/result", {})):
                self.assertEqual(self.request(path, body, token)[0], HTTPStatus.UNAUTHORIZED)
        self.native.enroll.assert_not_called()
        self.native.close.assert_not_called()
        self.assertFalse(self.coordination.completed.is_set())
        self.assertIsNone(self.coordination.peer)

    def test_allowed_pair_enrolls_and_completes_once(self):
        token = credential()
        self.assertEqual(self.request("/config", token=token), (HTTPStatus.OK, {"fixture": "configuration"}))
        self.assertEqual(self.request("/enroll", {}, token)[0], HTTPStatus.OK)
        self.assertEqual(self.request("/enroll", {}, token)[0], HTTPStatus.CONFLICT)
        result = {"passed": True, "assertions": ["device retired"]}
        responses = []
        workers = [threading.Thread(target=lambda: responses.append(self.request("/result", result, token))) for _ in range(2)]
        for worker in workers: worker.start()
        for worker in workers: worker.join()
        self.assertEqual(sorted(status for status, _ in responses), [HTTPStatus.OK, HTTPStatus.CONFLICT])
        self.native.enroll.assert_called_once()
        self.native.close.assert_called_once()
        self.assertTrue(self.coordination.completed.is_set())
        self.assertTrue(self.coordination.result["passed"])

    def test_invalid_body_or_out_of_order_result_cannot_finish_run(self):
        token = credential()
        self.assertEqual(self.request("/result", {"passed": True, "assertions": []}, token)[0], HTTPStatus.CONFLICT)
        self.assertEqual(self.request("/enroll", {}, token)[0], HTTPStatus.OK)
        for body in ([], {}, {"passed": "true", "assertions": []}, {"passed": True, "assertions": "wrong"},
                     {"passed": True, "assertions": [], "unexpected": True}):
            self.assertEqual(self.request("/result", body, token)[0], HTTPStatus.BAD_REQUEST)
        self.assertEqual(self.request("/result", token=token, raw=b"bad JSON")[0], HTTPStatus.BAD_REQUEST)
        self.assertEqual(self.request("/result", token=token, raw=b"", headers={"Content-Length": str(MAX_BODY_BYTES + 1)})[0], HTTPStatus.BAD_REQUEST)
        self.native.close.assert_not_called()
        self.assertFalse(self.coordination.completed.is_set())

    def test_source_policy_and_missing_assertions_fail_closed(self):
        self.coordination.network = ipaddress.ip_network("192.0.2.0/24")
        self.assertEqual(self.request("/config", token=credential())[0], HTTPStatus.UNAUTHORIZED)
        self.coordination.network = ipaddress.ip_network("127.0.0.0/8")
        self.request("/enroll", {}, credential())
        status, result = self.request("/result", {"passed": True, "assertions": []}, credential())
        self.assertEqual(status, HTTPStatus.OK)
        self.assertFalse(result["passed"])
        self.assertIn("device retired", result["missing"])

    def test_seed_is_removed_before_native_processes_are_launched(self):
        environment = {"KNIGHTBUS_NATIVE_TEST_SEED": "ab" * 32, "GITHUB_REPOSITORY": "fixture/project",
                       "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}
        self.assertEqual(authorization(environment), credential())
        self.assertNotIn("KNIGHTBUS_NATIVE_TEST_SEED", environment)
        with self.assertRaises(ValueError): authorization(environment)


if __name__ == "__main__": unittest.main()
