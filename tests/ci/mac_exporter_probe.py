"""Drive the built macOS exporter against an OS-visible synthetic HID device.

The small USB/IP messages here are independent test inputs and assertions, not
an alternate exporter/importer. Full native Windows coverage is a separate gate.
"""
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

DISCOVERY_SECONDS = 45
OPERATION_SECONDS = 15
PORT = 39471
USBIP_VERSION = 0x0111
IMPORT_REQUEST = 0x8003
IMPORT_REPLY = 0x0003
SUBMIT = 1
RETURN_SUBMIT = 3
BUS_ID_BYTES = 32
DEVICE_BYTES = 312
BUS_NUMBER_OFFSET = 288
HEADER_BYTES = 48
DATA_IN = 1
DATA_OUT = 0
INTERRUPT_INTERVAL = 10
REPORT_BYTES = 8
INITIAL_REPORT = bytes.fromhex("4b420123456789ab")
OUTPUT_REPORT = bytes.fromhex("017e03a5049906ff")
REPORT_DESCRIPTOR = bytes.fromhex("0600ff0901a101150026ff007508950809018102090291020903b102c0")


def receive(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise RuntimeError("Exporter closed before completing the reply")
        result.extend(chunk)
    return bytes(result)


def main():
    root = Path(os.environ["PROBE_DIR"])
    executable = Path("target/debug/knightbus-macos-exporter").resolve()
    assertions = []
    exporter = None
    with (root / "fixture.log").open("w") as fixture_log, (root / "exporter.log").open("w") as exporter_log:
        fixture = subprocess.Popen(["sudo", str(root / "usb-fixture")], stdout=fixture_log, stderr=subprocess.STDOUT)
        result = {"passed": False, "assertions": assertions}
        try:
            deadline = time.monotonic() + DISCOVERY_SECONDS
            registry = None
            while time.monotonic() < deadline:
                listing = subprocess.run([str(executable), "list"], capture_output=True, text=True, check=True, timeout=OPERATION_SECONDS).stdout
                (root / "devices.txt").write_text(listing)
                match = re.search(r"registry=(0x[0-9a-f]+) location=(0x[0-9a-f]+).*vid=1209 pid=4b01", listing)
                if match:
                    registry = match[1]
                    location = match[2]
                    break
                if fixture.poll() is not None:
                    raise RuntimeError("Synthetic peripheral exited before enumeration")
                time.sleep(1)
            assert registry, "KnightBus must enumerate the OS-visible synthetic device"
            assertions.append("real_exporter_enumerates_fixture")
            inspected = subprocess.run(["sudo", str(executable), "inspect", registry], capture_output=True, text=True, timeout=OPERATION_SECONDS)
            (root / "inspection.txt").write_text(inspected.stdout + inspected.stderr)
            assert inspected.returncode == 0, "Native descriptor inspection must succeed"
            assertions.append("real_exporter_reads_descriptors")
            exporter = subprocess.Popen(["sudo", str(executable), "serve", registry, str(PORT), "--capture", "--insecure-loopback"], stdout=exporter_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + OPERATION_SECONDS
            while time.monotonic() < deadline:
                try:
                    stream = socket.create_connection(("127.0.0.1", PORT), timeout=1)
                    break
                except OSError:
                    if exporter.poll() is not None:
                        raise RuntimeError("Exporter exited before listening")
                    time.sleep(1)
            else:
                raise TimeoutError("Exporter did not listen")
            with stream:
                stream.settimeout(OPERATION_SECONDS)
                bus = f"kb-{int(location, 16):016x}".encode()
                stream.sendall(struct.pack("!HHI", USBIP_VERSION, IMPORT_REQUEST, 0) + bus.ljust(BUS_ID_BYTES, b"\0"))
                version, operation, status = struct.unpack("!HHI", receive(stream, 8))
                assert (version, operation, status) == (USBIP_VERSION, IMPORT_REPLY, 0), "Native capture must accept import"
                metadata = receive(stream, DEVICE_BYTES)
                bus_number, device_number = struct.unpack_from("!II", metadata, BUS_NUMBER_OFFSET)
                device_id = (bus_number << 16) | device_number
                assertions.append("real_exporter_captures_device")
                sequence = 0

                def transfer(endpoint, direction, length, payload=b"", setup=bytes(8)):
                    nonlocal sequence
                    sequence += 1
                    interval = INTERRUPT_INTERVAL if endpoint else 0
                    request = struct.pack("!IIIIIIiiii8s", SUBMIT, sequence, device_id, direction, endpoint, 0, length, 0, 0, interval, setup)
                    stream.sendall(request + payload)
                    header = receive(stream, HEADER_BYTES)
                    command, returned_sequence = struct.unpack_from("!II", header)
                    status, actual = struct.unpack_from("!ii", header, 20)
                    assert (command, returned_sequence, status) == (RETURN_SUBMIT, sequence, 0)
                    assert 0 <= actual <= length
                    return receive(stream, actual) if direction == DATA_IN else actual

                setup = struct.pack("<BBHHH", 0x81, 6, 0x2200, 0, len(REPORT_DESCRIPTOR))
                assert transfer(0, DATA_IN, len(REPORT_DESCRIPTOR), setup=setup) == REPORT_DESCRIPTOR
                assertions.append("native_control_report_descriptor_exact")
                assert transfer(1, DATA_IN, REPORT_BYTES) == INITIAL_REPORT
                assertions.append("native_interrupt_input_exact")
                assert transfer(1, DATA_OUT, REPORT_BYTES, payload=OUTPUT_REPORT) == REPORT_BYTES
                assertions.append("native_interrupt_output_length_exact")
                assert transfer(1, DATA_IN, REPORT_BYTES) == OUTPUT_REPORT
                assertions.append("native_interrupt_output_reaches_device_and_echoes")
            exporter.wait(timeout=OPERATION_SECONDS)
            log = (root / "exporter.log").read_text()
            assert "exporter shutdown; budget=Usage { bytes: 0, requests: 0 }" in log
            assertions.append("native_capture_released_and_budget_zero")
            result["passed"] = True
        except Exception as error:
            result["error"] = str(error)
        finally:
            registry_dump = subprocess.run(["ioreg", "-p", "IOUSB", "-l", "-w", "0"], capture_output=True, text=True, timeout=OPERATION_SECONDS)
            (root / "usb-registry.txt").write_text(registry_dump.stdout + registry_dump.stderr)
            registry_dump = subprocess.run(["ioreg", "-r", "-c", "IOUSBHostDevice", "-l", "-w", "0"], capture_output=True, text=True, timeout=OPERATION_SECONDS)
            (root / "usb-host-devices.txt").write_text(registry_dump.stdout + registry_dump.stderr)
            for process in (exporter, fixture):
                if process and process.poll() is None:
                    subprocess.run(["sudo", "kill", str(process.pid)], check=False, timeout=OPERATION_SECONDS)
            (root / "native-exporter-result.json").write_text(json.dumps(result, indent=2))
            print(json.dumps(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
