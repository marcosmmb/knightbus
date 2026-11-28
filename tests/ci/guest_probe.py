"""Boot the official Windows guest with QEMU and collect native USB evidence."""
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import time

from native_host import NativeHost

HTTP_PORT = 39472
GUEST_MEMORY_MIB = 4096
GUEST_CPUS = 2
GUEST_TIMEOUT_SECONDS = 1200
POLL_SECONDS = 5
SCREENSHOT_SECONDS = 120
MAX_RESULT_BYTES = 1024 * 1024
PACKET_HEADER_BYTES = 96  # Ethernet/IP/TCP headers; avoid capturing full payloads.
SHUTDOWN_SECONDS = 120
REQUIRED_NATIVE_ASSERTIONS = frozenset({
    "windows_guest_booted_and_reached_host",
    "signed_driver_controller_started_in_guest",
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


def screenshot_guest(monitor, root):
    screenshot = root / "guest-screen.png"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(POLL_SECONDS)
        sock.connect(str(monitor))
        with sock.makefile("rwb") as connection:
            json.loads(connection.readline())  # QMP greeting.
            for request in [
                {"execute": "qmp_capabilities"},
                {"execute": "screendump", "arguments": {"filename": str(screenshot), "format": "png"}},
                {"execute": "query-status"},
                {"execute": "query-blockstats"},
                {"execute": "human-monitor-command", "arguments": {"command-line": "info registers"}},
            ]:
                connection.write(json.dumps(request).encode() + b"\n")
                connection.flush()
                while True:
                    response = json.loads(connection.readline())
                    if "error" in response:
                        raise RuntimeError(f"QEMU monitor: {response}")
                    if "return" in response:
                        break
                if request["execute"].startswith("query-") or request["execute"] == "human-monitor-command":
                    (root / f'qemu-{request["execute"]}.json').write_text(json.dumps(response))


def main():
    root = Path(os.environ["PROBE_DIR"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    completed = threading.Event()
    result = {"passed": False, "error": "Guest did not report a result"}
    native = NativeHost(root) if os.environ.get("NATIVE_E2E") == "1" else None
    configuration = {"mode": "native-driver-capability"}
    if native:
        try:
            configuration = native.start()
        except Exception:
            native.close()
            raise

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/config":
                data = json.dumps(configuration).encode()
            elif self.path == "/payload.zip":
                data = (root / "payload.zip").read_bytes()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json" if self.path == "/config" else "application/zip")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            nonlocal result
            if self.path not in ("/result", "/enroll", "/progress"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_RESULT_BYTES:
                self.send_error(413)
                return
            incoming = json.loads(self.rfile.read(length).decode("utf-8-sig"))
            if self.path == "/progress":
                with (root / "guest-progress.log").open("a") as log:
                    log.write(json.dumps(incoming) + "\n")
                print(f"Guest progress: {incoming}", flush=True)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")
                return
            if self.path == "/enroll":
                try:
                    if not native:
                        raise RuntimeError("Native exporter was not configured")
                    response = json.dumps(native.enroll(incoming)).encode()
                except Exception as error:
                    self.send_error(500, str(error))
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)
                return
            result = incoming
            if native and result.get("passed"):
                missing = REQUIRED_NATIVE_ASSERTIONS.difference(result.get("assertions", []))
                if missing:
                    result["passed"] = False
                    result["error"] = f"Guest omitted required native assertions: {sorted(missing)}"
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
            completed.set()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monitor = root / "monitor.sock"
    image = Path(os.environ["WINDOWS_VHD"]).resolve()
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise RuntimeError("QEMU is not installed")
    accelerator = os.environ.get("QEMU_ACCEL", "hvf")
    if accelerator not in ("hvf", "tcg", "kvm"):
        raise ValueError("Unsupported experiment accelerator")
    cpu = "max" if accelerator == "tcg" else "host"
    acceleration = "tcg,thread=multi" if accelerator == "tcg" else accelerator
    persist_boot = os.environ.get("PERSIST_GUEST_BOOT") == "1"
    legacy = os.environ.get("QEMU_PROFILE") == "legacy"
    if legacy and accelerator == "tcg":
        cpu = "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt"
    command = [qemu, "-machine", "pc" if legacy else "q35", "-accel", acceleration, "-cpu", cpu,
               "-smp", str(1 if legacy else GUEST_CPUS),
               "-m", str(GUEST_MEMORY_MIB), "-drive", f"file={image},format=vpc,if=ide",
               "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
               "-object", f"filter-dump,id=nettrace,netdev=net0,file={root / 'guest-network.pcap'},maxlen={PACKET_HEADER_BYTES}",
               "-display", "none", "-serial", f"file:{root / 'serial.log'}",
               "-qmp", f"unix:{monitor},server=on,wait=off", "-rtc", "base=utc"]
    if not persist_boot:
        command.append("-snapshot")
    with (root / "qemu.log").open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + GUEST_TIMEOUT_SECONDS
            next_screenshot = time.monotonic() + POLL_SECONDS
            while not completed.wait(POLL_SECONDS):
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited with {process.returncode}: {(root / 'qemu.log').read_text()}")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Windows guest did not report before deadline")
                if time.monotonic() >= next_screenshot:
                    try:
                        screenshot_guest(monitor, root)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        print(f"Screenshot unavailable: {error}", flush=True)
                    print("Waiting for Windows guest", flush=True)
                    next_screenshot = time.monotonic() + SCREENSHOT_SECONDS
            if persist_boot:
                process.wait(timeout=SHUTDOWN_SECONDS)
                if process.returncode != 0:
                    raise RuntimeError("Prepared Windows image did not shut down cleanly")
                result.setdefault("assertions", []).append("windows_guest_clean_shutdown")
        except Exception as error:
            result["passed"] = False
            result["error"] = str(error)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=POLL_SECONDS)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            server.shutdown()
            if native:
                try:
                    native.close()
                except Exception as error:
                    result["passed"] = False
                    result["cleanup_error"] = str(error)
                result.setdefault("assertions", []).extend(native.assertions)
    (root / "guest-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
