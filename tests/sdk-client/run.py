#!/usr/bin/env python3
"""Compile the C++17 wrapper regression test and run it against an isolated daemon.

First build: cargo build -p knightbus -p knightbusd -p knightbus-ffi
No USB devices are selected or captured. CXX may select a C++17 compiler.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time


def main():
    """Use the real SDK and service, and retire only the process started here."""
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=root / "target/debug")
    args = parser.parse_args()
    binaries = args.binaries.resolve()
    suffix = ".exe" if sys.platform == "win32" else ""
    library = binaries / ("knightbus.dll" if suffix else "libknightbus.dylib" if sys.platform == "darwin" else "libknightbus.so")
    with tempfile.TemporaryDirectory(prefix="kb-sdk-") as temporary:
        directory = Path(temporary)
        directory.chmod(0o700)
        endpoint = str(directory / "control") if not suffix else rf"\\.\pipe\kb-sdk-{os.getpid()}"
        executable = directory / ("client" + suffix)
        command = [*shlex.split(os.environ.get("CXX", "c++")), "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-I", str(root / "crates/knightbus-ffi/include"), str(Path(__file__).with_name("client.cpp")), "-o", str(executable)]
        if sys.platform.startswith("linux"):
            command.append("-ldl")
        subprocess.run(command, check=True)
        with (directory / "daemon.log").open("w+") as log:
            daemon = subprocess.Popen([str(binaries / ("knightbusd" + suffix)), "--desktop", str(directory / "state"), endpoint], stdout=log, stderr=log)
            cli = [str(binaries / ("knightbus" + suffix)), "manage", endpoint]
            try:
                for _ in range(50):
                    if daemon.poll() is not None:
                        log.seek(0)
                        raise RuntimeError(log.read())
                    probe = subprocess.run([*cli, "info"], capture_output=True, timeout=3)
                    if probe.returncode == 0:
                        break
                    time.sleep(0.05)
                else:
                    raise TimeoutError("isolated service did not start")
                subprocess.run([str(executable), str(library), endpoint], check=True, timeout=15)
            finally:
                try:
                    subprocess.run([*cli, "shutdown"], capture_output=True, timeout=3)
                except subprocess.TimeoutExpired:
                    pass
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=5)
    print("C++ SDK client regression tests passed")


if __name__ == "__main__":
    main()
