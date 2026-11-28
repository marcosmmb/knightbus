"""Run both real native hosts over the CI overlay network."""
import argparse
from http import HTTPStatus
import http.server
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error

from native_host import NativeHost

HTTP_PORT = 39472
READY_SECONDS = 60
PEER_SECONDS = 600
REQUEST_SECONDS = 60
POLL_SECONDS = 2
MAX_BODY_BYTES = 1024 * 1024
REQUIRED = frozenset({
    "hosted_windows_signed_controller_ready",
    "fresh_identities_paired_in_both_real_hosts",
    "real_windows_importer_attached_over_knightbus_tls",
    "windows_hid_vid_pid_enumerated",
    "windows_control_input_payload_exact",
    "windows_interrupt_input_payload_exact",
    "windows_control_output_echo_exact",
    "windows_interrupt_output_completed",
    "windows_interrupt_round_trip_payload_exact",
    "windows_hid_device_removed_after_detach",
    "native_windows_importer_budget_zero_after_detach",
})


def host(root):
    address = str(ipaddress.IPv4Address(os.environ["TAILSCALE_IP"]))
    native = NativeHost(root, address, address)
    completed = threading.Event()
    result = {"passed": False, "error": "Windows peer did not complete", "assertions": []}
    server = None
    try:
        config = native.start()

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, value, status=HTTPStatus.OK):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/config":
                    self.reply(config)
                else:
                    self.reply({"error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)

            def do_POST(self):
                nonlocal result
                try:
                    self.connection.settimeout(REQUEST_SECONDS)
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= MAX_BODY_BYTES:
                        raise ValueError("Invalid request size")
                    incoming = json.loads(self.rfile.read(length).decode("utf-8-sig"))
                    if self.path == "/enroll":
                        self.reply(native.enroll(incoming))
                    elif self.path == "/result":
                        result = incoming
                        checks = result.get("assertions")
                        if not isinstance(checks, list) or not all(isinstance(check, str) for check in checks):
                            raise ValueError("Assertion report must be an array of strings")
                        missing = REQUIRED.difference(result.get("assertions", []))
                        result["passed"] = result.get("passed") is True and not missing
                        if missing:
                            result["missing"] = sorted(missing)
                        try:
                            native.close()
                        except Exception as error:
                            result["passed"] = False
                            result["cleanup_error"] = str(error)
                        result["assertions"] = result.get("assertions", []) + native.assertions
                        self.reply(result)
                        completed.set()
                    else:
                        self.reply({"error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)
                except Exception as error:
                    self.reply({"error": str(error)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                    if self.path == "/result":
                        result = {"passed": False, "error": str(error), "assertions": native.assertions}
                        completed.set()

        server = http.server.ThreadingHTTPServer((address, HTTP_PORT), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        (root / "endpoint.json").write_text(json.dumps({"url": f"http://{address}:{HTTP_PORT}"}))
        if not completed.wait(PEER_SECONDS):
            raise TimeoutError("Windows peer did not complete before deadline")
    except Exception as error:
        result["passed"] = False
        result["error"] = str(error)
    finally:
        if server:
            server.shutdown()
            server.server_close()
        try:
            native.close()
        except Exception as error:
            result["passed"] = False
            result["cleanup_error"] = str(error)
        (root / "native-result.json").write_text(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


def start(root):
    with (root / "harness.log").open("w") as log:
        process = subprocess.Popen([sys.executable, __file__, "host"], stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + READY_SECONDS
    while not (root / "endpoint.json").exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("Native host failed to start: " + (root / "harness.log").read_text())
        time.sleep(POLL_SECONDS)
    return 0


def client(root):
    deadline = time.monotonic() + PEER_SECONDS
    endpoint = root / "peer"
    artifact = f"native-endpoint-{os.environ['GITHUB_RUN_ATTEMPT']}"
    while True:
        downloaded = subprocess.run(["gh", "run", "download", os.environ["GITHUB_RUN_ID"],
            "--repo", os.environ["GITHUB_REPOSITORY"], "--name", artifact, "--dir", str(endpoint)],
            capture_output=True, text=True, timeout=REQUEST_SECONDS)
        if downloaded.returncode == 0:
            break
        if time.monotonic() >= deadline:
            raise TimeoutError("macOS endpoint artifact did not arrive")
        time.sleep(POLL_SECONDS)
    url = json.loads((endpoint / "endpoint.json").read_text())["url"]
    test = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        str(root / "hosted-windows-test.ps1"), "-HostUrl", url], timeout=PEER_SECONDS)
    result = json.loads((root / "windows-result.json").read_text(encoding="utf-8-sig"))
    result["passed"] = result.get("passed") is True and test.returncode == 0
    request = urllib.request.Request(url + "/result", data=json.dumps(result).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=REQUEST_SECONDS) as response:
            combined = json.load(response)
    except urllib.error.HTTPError as error:
        combined = {"passed": False, "error": error.read().decode(), "assertions": result.get("assertions", [])}
    (root / "native-result.json").write_text(json.dumps(combined, indent=2))
    return 0 if combined.get("passed") is True else 1


def wait(root):
    deadline = time.monotonic() + PEER_SECONDS
    while not (root / "native-result.json").exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("Native test did not finish")
        time.sleep(POLL_SECONDS)
    print((root / "harness.log").read_text())
    result = json.loads((root / "native-result.json").read_text())
    print(json.dumps(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["start", "host", "client", "wait"])
    args = parser.parse_args()
    raise SystemExit(globals()[args.mode](Path(os.environ["PROBE_DIR"]).resolve()))
