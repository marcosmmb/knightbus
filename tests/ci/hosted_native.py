"""Run both real native hosts over the CI overlay network."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.parse
import urllib.error

from native_host import NativeHost
from coordination import Coordination, Server, TAILNET, authorization

HTTP_PORT = 39472
READY_SECONDS = 60
PEER_SECONDS = 600
REQUEST_SECONDS = 60
POLL_SECONDS = 2
WINDOWS_REQUIRED = frozenset({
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


PAIRS = frozenset({'mac-windows', 'mac-linux', 'linux-windows', 'linux-linux', 'windows-linux', 'windows-windows', 'mac-mac', 'linux-mac', 'windows-mac'})


def pair():
    value = os.environ.get('NATIVE_PAIR', 'mac-windows')
    if value not in PAIRS:
        raise ValueError('Unknown native exporter/importer pair')
    return value


def required_checks(selected):
    if selected in {'mac-mac', 'linux-mac', 'windows-mac'}:
        from macos_native import REQUIRED
        return REQUIRED
    if selected in {'mac-linux', 'linux-linux', 'windows-linux'}:
        from linux_native import REQUIRED
        return REQUIRED
    if selected in {'mac-windows', 'linux-windows', 'windows-windows'}:
        return WINDOWS_REQUIRED
    raise ValueError('Unknown native exporter/importer pair')


def host(root):
    address = str(ipaddress.IPv4Address(os.environ["TAILSCALE_IP"]))
    credential = authorization()
    if ipaddress.ip_address(address) not in TAILNET:
        raise ValueError("Native CI must bind its overlay address")
    if pair().startswith('linux-'):
        from linux_native import LinuxHost
        native = LinuxHost(root, address, address)
    elif pair().startswith('windows-'):
        from windows_native import WindowsHost
        native = WindowsHost(root, address, address)
    else:
        native = NativeHost(root, address, address)
    result = {"passed": False, "error": "Importer peer did not complete", "assertions": []}
    server = None
    try:
        config = native.start()

        coordination = Coordination(native, config, credential, required_checks(pair()))
        server = Server((address, HTTP_PORT), coordination.handler())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        (root / "endpoint.json").write_text(json.dumps({"url": f"http://{address}:{HTTP_PORT}"}))
        if not coordination.completed.wait(PEER_SECONDS):
            raise TimeoutError("Importer peer did not complete before deadline")
        result = coordination.result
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
    credential = authorization()
    deadline = time.monotonic() + PEER_SECONDS
    endpoint = root / "peer"
    artifact = f"native-endpoint-{pair()}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    while True:
        downloaded = subprocess.run(["gh", "run", "download", os.environ["GITHUB_RUN_ID"],
            "--repo", os.environ["GITHUB_REPOSITORY"], "--name", artifact, "--dir", str(endpoint)],
            capture_output=True, text=True, timeout=REQUEST_SECONDS)
        if downloaded.returncode == 0:
            break
        if time.monotonic() >= deadline:
            raise TimeoutError("Exporter endpoint artifact did not arrive")
        time.sleep(POLL_SECONDS)
    url = json.loads((endpoint / "endpoint.json").read_text())["url"]
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.port != HTTP_PORT or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or ipaddress.ip_address(parsed.hostname) not in TAILNET:
        raise ValueError("Invalid native CI overlay endpoint")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        if pair().endswith(('-linux', '-mac')):
            if pair().endswith('-mac'):
                from macos_native import importer
            else:
                from linux_native import importer
            request = urllib.request.Request(url + '/config', headers={'Authorization': credential})
            with opener.open(request, timeout=REQUEST_SECONDS) as response:
                config = json.load(response)
            def enroll(identity):
                request = urllib.request.Request(url + '/enroll', data=json.dumps(identity).encode(),
                    headers={'Content-Type': 'application/json', 'Authorization': credential}, method='POST')
                with opener.open(request, timeout=REQUEST_SECONDS) as response:
                    return json.load(response)
            result = importer(root, config, enroll)
        else:
            environment = dict(os.environ, KNIGHTBUS_NATIVE_RUN_AUTH=credential)
            test = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                str(root / "hosted-windows-test.ps1"), "-HostUrl", url], timeout=PEER_SECONDS, env=environment)
            result = json.loads((root / "windows-result.json").read_text(encoding="utf-8-sig"))
            result["passed"] = result.get("passed") is True and test.returncode == 0
    except Exception as error:
        result = {'passed': False, 'assertions': [], 'error': str(error)}
    request = urllib.request.Request(url + "/result", data=json.dumps(result).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": credential}, method="POST")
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
