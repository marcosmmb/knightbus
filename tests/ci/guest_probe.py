"""Boot the official Windows guest with QEMU/HVF and collect native-driver evidence."""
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


def screenshot_guest(monitor, root):
    screenshot = root / "guest-screen.ppm"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(POLL_SECONDS)
        sock.connect(str(monitor))
        with sock.makefile("rwb") as connection:
            json.loads(connection.readline())  # QMP greeting.
            for request in [
                {"execute": "qmp_capabilities"},
                {"execute": "screendump", "arguments": {"filename": str(screenshot)}},
                {"execute": "query-status"},
            ]:
                connection.write(json.dumps(request).encode() + b"\n")
                connection.flush()
                while True:
                    response = json.loads(connection.readline())
                    if "error" in response:
                        raise RuntimeError(f"QEMU monitor: {response}")
                    if "return" in response:
                        break
            (root / "qemu-status.json").write_text(json.dumps(response))
    subprocess.run(["sips", "-s", "format", "png", str(screenshot), "--out", str(root / "guest-screen.png")],
                   check=True, capture_output=True, timeout=POLL_SECONDS)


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
            if self.path not in ("/result", "/enroll"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_RESULT_BYTES:
                self.send_error(413)
                return
            incoming = json.loads(self.rfile.read(length).decode("utf-8-sig"))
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
    if accelerator not in ("hvf", "tcg"):
        raise ValueError("Unsupported experiment accelerator")
    cpu = "host" if accelerator == "hvf" else "max"
    acceleration = "hvf" if accelerator == "hvf" else "tcg,thread=multi"
    command = [qemu, "-machine", "q35", "-accel", acceleration, "-cpu", cpu, "-smp", str(GUEST_CPUS),
               "-m", str(GUEST_MEMORY_MIB), "-drive", f"file={image},format=vpc,if=ide",
               "-snapshot", "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
               "-display", "none", "-serial", f"file:{root / 'serial.log'}",
               "-qmp", f"unix:{monitor},server=on,wait=off", "-rtc", "base=utc"]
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
        except Exception as error:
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
                    result["error"] = str(error)
                result.setdefault("assertions", []).extend(native.assertions)
    (root / "guest-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
