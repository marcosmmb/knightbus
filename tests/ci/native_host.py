"""Orchestrate the real macOS executable and an OS-visible USB test peripheral."""
import base64
from pathlib import Path
import re
import subprocess
import time

DISCOVERY_SECONDS = 45
COMMAND_SECONDS = 20
POLL_SECONDS = 1
DATA_PORT = 39473
CONTROL_PORT = 39474


class NativeHost:
    def __init__(self, root, listen_host, advertised_host):
        self.root = root
        self.listen_host = listen_host
        self.advertised_host = advertised_host
        self.executable = Path("target/debug/knightbus-macos-exporter").resolve()
        self.state = root / "exporter-identity"
        self.management = root / "management" / "socket"
        self.processes = []
        self.logs = []
        self.assertions = []
        self.exporter = None
        self.shutdown_confirmed = False

    def command(self, *args):
        completed = subprocess.run(["sudo", str(self.executable), *map(str, args)],
                                   capture_output=True, text=True, timeout=COMMAND_SECONDS)
        if completed.returncode:
            raise RuntimeError(f"Native exporter {args[0]} failed: {completed.stderr.strip()}")
        return completed.stdout.strip()

    def launch(self, name, command):
        log = (self.root / name).open("w")
        self.logs.append(log)
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        return process

    def start(self):
        fixture = self.launch("fixture.log", ["sudo", str(self.root / "usb-fixture")])
        deadline = time.monotonic() + DISCOVERY_SECONDS
        while time.monotonic() < deadline:
            listing = self.command("list")
            (self.root / "devices.txt").write_text(listing)
            match = re.search(r"registry=(0x[0-9a-f]+) location=(0x[0-9a-f]+).*vid=1209 pid=4b01", listing)
            if match:
                self.registry, location = match.groups()
                self.bus = f"kb-{int(location, 16):016x}"
                break
            if fixture.poll() is not None:
                raise RuntimeError("Native USB fixture exited before enumeration")
            time.sleep(POLL_SECONDS)
        else:
            raise TimeoutError("Real exporter did not enumerate the native USB fixture")
        self.assertions.append("real_macos_exporter_enumerates_native_usb_fixture")
        (self.root / "inspection.txt").write_text(self.command("inspect", self.registry))
        self.assertions.append("real_macos_exporter_reads_native_descriptors")
        fingerprint = self.command("identity", self.state)
        certificate = subprocess.run(["sudo", "cat", str(self.state / "certificate.der")],
                                     capture_output=True, check=True, timeout=COMMAND_SECONDS).stdout
        return {"mode": "native-usb-e2e", "fingerprint": fingerprint,
                "certificate": base64.b64encode(certificate).decode()}

    def enroll(self, enrollment):
        if self.exporter is not None:
            raise RuntimeError("Only one importer enrollment is allowed")
        certificate = self.root / "importer.der"
        certificate.write_bytes(base64.b64decode(enrollment["certificate"], validate=True))
        fingerprint = enrollment["fingerprint"]
        self.command("pair", self.state, certificate, fingerprint)
        subprocess.run(["sudo", "mkdir", "-m", "700", str(self.management.parent)],
                       check=True, timeout=COMMAND_SECONDS)
        self.exporter = self.launch("exporter.log", ["sudo", str(self.executable), "serve",
            self.registry, f"{self.listen_host}:{DATA_PORT}", f"{self.listen_host}:{CONTROL_PORT}",
            str(self.state), fingerprint, "--capture", str(self.management)])
        deadline = time.monotonic() + COMMAND_SECONDS
        while time.monotonic() < deadline:
            if self.exporter.poll() is not None:
                raise RuntimeError("Real exporter exited before TLS listeners became ready")
            if "usb=" in (self.root / "exporter.log").read_text():
                return {"data": f"{self.advertised_host}:{DATA_PORT}",
                        "control": f"{self.advertised_host}:{CONTROL_PORT}", "bus": self.bus}
            time.sleep(POLL_SECONDS)
        raise TimeoutError("Real exporter did not start its TLS listeners")

    def close(self):
        try:
            if self.exporter is not None and not self.shutdown_confirmed:
                exit_code = self.exporter.poll()
                if exit_code is not None:
                    raise RuntimeError(f"Exporter exited before managed shutdown (exit code {exit_code})")
                self.command("manage", self.management, "shutdown")
                self.exporter.wait(timeout=COMMAND_SECONDS)
                if self.exporter.returncode != 0:
                    raise RuntimeError("Exporter did not shut down cleanly")
                self.shutdown_confirmed = True
                self.assertions.append("native_macos_exporter_shutdown_completed")
        finally:
            for process in reversed(self.processes):
                if process.poll() is None:
                    subprocess.run(["sudo", "kill", str(process.pid)], check=False,
                                   timeout=COMMAND_SECONDS)
                    process.wait(timeout=COMMAND_SECONDS)
            for log in self.logs:
                log.close()
