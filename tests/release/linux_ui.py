"""Exercise the extracted Debian desktop against a private, real service."""
import filecmp
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

START_TIMEOUT = 45
STOP_TIMEOUT = 10
POLL_INTERVAL = 0.2


def wait_for(process, predicate, description):
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{process.args[0]} exited with {process.returncode} before {description}")
        if predicate():
            return
        time.sleep(POLL_INTERVAL)
    raise TimeoutError(description)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def smoke(packages):
    desktop = packages / "desktop"
    installer = packages / "downloads/knightbus-desktop-linux-x64.deb"
    if not filecmp.cmp(installer, desktop / "knightbus-desktop-amd64.deb", shallow=False):
        raise ValueError("Linux download differs from the verified installer")
    with tempfile.TemporaryDirectory(prefix="kb-ui-", dir="/tmp") as work:
        root = Path(work)
        subprocess.run(["dpkg-deb", "--extract", installer, root], check=True)
        binary = root / "usr/bin/knightbus-desktop"
        if list(binary.parent.iterdir()) != [binary] or not filecmp.cmp(binary, desktop / binary.name, shallow=False):
            raise ValueError("Invalid desktop-only executable set")
        subprocess.run(["desktop-file-validate", root / "usr/share/applications/io.knightbus.desktop"], check=True)
        metadata = json.loads((desktop / "release.json").read_text())
        if subprocess.check_output([binary, "--version"], text=True).strip() != "KnightBus " + metadata["version"]:
            raise ValueError("Desktop version mismatch")
        env = dict(os.environ, HOME=work, XDG_RUNTIME_DIR=work, XDG_CONFIG_HOME=work,
                   XDG_CACHE_HOME=work, XDG_DATA_HOME=work, GDK_BACKEND="x11",
                   LIBGL_ALWAYS_SOFTWARE="1", WEBKIT_DISABLE_DMABUF_RENDERER="1")
        endpoint = root / "knightbus/control"
        endpoint.parent.mkdir(mode=0o700)
        daemon = subprocess.Popen([packages / "service/knightbusd", "--desktop", root / "identity",
                                   endpoint, "--identity-protection", "owner-only"], env=env)
        try:
            wait_for(daemon, endpoint.is_socket, "service socket creation")
            app = subprocess.Popen([binary], env=env)
            try:
                wait_for(app, lambda: subprocess.run(
                    ["xdotool", "search", "--all", "--onlyvisible", "--pid", str(app.pid),
                     "--name", "^KnightBus$"], stdout=subprocess.DEVNULL).returncode == 0, "visible KnightBus window")
                # Only the real frontend invokes defaults and requests the initial
                # inventory. A blank webview never opens the management connection.
                wait_for(app, lambda: str(endpoint) in subprocess.check_output(
                    ["ss", "-xH", "state", "established"], text=True).split(), "desktop connection to service")
            finally:
                stop(app)
            subprocess.run([packages / "service/knightbus", "manage", endpoint, "shutdown"],
                           check=True, timeout=STOP_TIMEOUT, env=env)
            if daemon.wait(timeout=STOP_TIMEOUT):
                raise RuntimeError("Service failed on shutdown")
        finally:
            stop(daemon)


if __name__ == "__main__":
    smoke(Path(sys.argv[1]).resolve())
