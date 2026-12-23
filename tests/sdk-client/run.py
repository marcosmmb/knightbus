#!/usr/bin/env python3
"""Compile and run C/C++ clients against the real SDK and an isolated daemon.

First build: cargo build -p knightbus -p knightbusd
             cargo build -p knightbus-ffi
No USB devices are selected or captured. CC/CXX may select native compilers.
On Windows run from a Visual Studio developer prompt (MSVC or clang-cl).
"""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

START_ATTEMPTS = 50
START_INTERVAL_SECONDS = 0.05
PROBE_TIMEOUT_SECONDS = 3
CLIENT_TIMEOUT_SECONDS = 15
STOP_TIMEOUT_SECONDS = 5


def compiler_command(root, directory, binaries, language, include=None):
    """Keep MSVC options separate from GCC/Clang; all outputs stay in the fixture."""
    windows = sys.platform == "win32"
    cpp = language == "c++"
    compiler = shlex.split(os.environ.get("CXX" if cpp else "CC", "cl" if windows else "c++" if cpp else "cc"))
    msvc = Path(compiler[0]).stem.lower() in ("cl", "clang-cl")
    include = (include or root / "crates/knightbus-ffi/include").resolve()
    source = Path(__file__).with_name("client.cpp") if cpp else root / "crates/knightbus-ffi/examples/control.c"
    executable = directory / (("client" if cpp else "control") + (".exe" if windows else ""))
    if msvc:
        flags = ["/nologo", "/W4", "/WX", "/std:c++17" if cpp else "/std:c11",
                 "/EHsc", "/D_CRT_SECURE_NO_WARNINGS", "/I" + str(include),
                 str(source), "/Fe:" + str(executable), "/Fo:" + str(directory / (executable.stem + ".obj"))]
        if not cpp:
            flags.append(str(binaries / "knightbus.dll.lib"))
    else:
        flags = ["-std=c++17" if cpp else "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(include), str(source), "-o", str(executable)]
        if cpp:
            flags.append("-pthread")
            if sys.platform.startswith("linux"):
                flags.append("-ldl")
        else:
            flags.extend(["-L", str(binaries), "-lknightbus"])
            if not windows:
                flags.append("-Wl,-rpath," + str(binaries))
    return [*compiler, *flags], executable


def main():
    """Use the real SDK and service, and retire only the process started here."""
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=root / "target/debug")
    parser.add_argument("--prepare", type=Path, help="Compile Windows clients and stage built binaries for an isolated-account test")
    parser.add_argument("--include", type=Path, help="Compile against packaged public headers")
    args = parser.parse_args()
    binaries = args.binaries.resolve()
    suffix = ".exe" if sys.platform == "win32" else ""
    library = binaries / ("knightbus.dll" if suffix else "libknightbus.dylib" if sys.platform == "darwin" else "libknightbus.so")
    if args.prepare is not None:
        if not suffix:
            parser.error("--prepare requires Windows")
        directory = args.prepare.resolve()
        directory.mkdir(parents=True, exist_ok=True)
        for language in ("c", "c++"):
            command, _ = compiler_command(root, directory, binaries, language, args.include)
            subprocess.run(command, check=True, cwd=directory)
        for name in ("knightbus.exe", "knightbusd.exe", "knightbus.dll"):
            shutil.copy2(binaries / name, directory / name)
        return
    # Keep UNIX sockets below the native path limit, including long macOS TMPDIRs.
    with tempfile.TemporaryDirectory(prefix="kb-sdk-", dir=None if suffix else "/tmp") as temporary:
        directory = Path(temporary)
        directory.chmod(0o700)
        endpoint = str(directory / "control.sock") if not suffix else rf"\\.\pipe\kb-sdk-{os.getpid()}"
        executables = []
        for language in ("c", "c++"):
            command, executable = compiler_command(root, directory, binaries, language, args.include)
            subprocess.run(command, check=True, cwd=directory)
            executables.append(executable)
        environment = os.environ.copy()
        if suffix:
            environment["PATH"] = str(binaries) + os.pathsep + environment.get("PATH", "")
        with (directory / "daemon.log").open("w+") as log:
            daemon = subprocess.Popen([str(binaries / ("knightbusd" + suffix)), "--desktop", str(directory / "state"), endpoint, "--identity-protection", "owner-only"], stdout=log, stderr=log)
            cli = [str(binaries / ("knightbus" + suffix)), "manage", endpoint]
            try:
                for _ in range(START_ATTEMPTS):
                    if daemon.poll() is not None:
                        log.seek(0)
                        raise RuntimeError(log.read())
                    probe = subprocess.run([*cli, "info"], capture_output=True, timeout=PROBE_TIMEOUT_SECONDS)
                    if probe.returncode == 0:
                        break
                    time.sleep(START_INTERVAL_SECONDS)
                else:
                    raise TimeoutError("isolated service did not start")
                subprocess.run([str(executables[0]), endpoint], check=True, timeout=CLIENT_TIMEOUT_SECONDS, env=environment)
                subprocess.run([str(executables[1]), str(library), endpoint], check=True, timeout=CLIENT_TIMEOUT_SECONDS, env=environment)
            finally:
                try:
                    subprocess.run([*cli, "shutdown"], capture_output=True, timeout=PROBE_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
                try:
                    daemon.wait(timeout=STOP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=STOP_TIMEOUT_SECONDS)
    print("C and C++ SDK client regression tests passed")


if __name__ == "__main__":
    main()
