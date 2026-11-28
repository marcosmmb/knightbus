"""Measure hosted-runner TCP/UDP reachability; never execute received data."""
import argparse
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time

PORT = 39470
BUFFER_BYTES = 256
IO_TIMEOUT_SECONDS = 3
PROBE_SECONDS = 45
SERVER_SECONDS = 900
RENDEZVOUS_SECONDS = 600
POLL_SECONDS = 5
PUBLIC_IP_URL = "https://api.ipify.org"


def public_ip():
    response = subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--max-time", str(PROBE_SECONDS), PUBLIC_IP_URL],
        check=True, capture_output=True, text=True, timeout=PROBE_SECONDS,
    )
    return str(ipaddress.IPv4Address(response.stdout.strip()))


def serve(directory):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    for sock in (udp, tcp):
        sock.bind(("0.0.0.0", PORT))
        sock.settimeout(IO_TIMEOUT_SECONDS)
    tcp.listen()
    token = secrets.token_hex(16)
    (directory / "endpoint.json").write_text(json.dumps({
        "ip": public_ip(), "port": PORT, "token": token,
        "hostname": socket.gethostname(),
    }))
    deadline = time.monotonic() + SERVER_SECONDS

    def echo(sock, datagram):
        while time.monotonic() < deadline:
            peers = []
            if datagram:
                for path in directory.glob("punch-*.json"):
                    peer = json.loads(path.read_text())
                    peers.append(peer)
                    sock.sendto(peer["token"].encode(), (peer["ip"], peer["port"]))
            try:
                if datagram:
                    data, address = sock.recvfrom(BUFFER_BYTES)
                    if data == token.encode():
                        sock.sendto(data, address)
                    for peer in peers:
                        if data == peer["token"].encode():
                            (directory / f"punched-{peer['name']}.json").write_text(json.dumps({
                                "reachable": True, "observed_endpoint": address,
                            }))
                else:
                    conn, _ = sock.accept()
                    with conn:
                        conn.settimeout(IO_TIMEOUT_SECONDS)
                        data = conn.recv(BUFFER_BYTES)
                        if data == token.encode():
                            conn.sendall(data)
            except (TimeoutError, OSError):
                continue

    threads = [threading.Thread(target=echo, args=(tcp, False)),
               threading.Thread(target=echo, args=(udp, True))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def start(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "server.log").open("w") as log:
        process = subprocess.Popen([sys.executable, __file__, "serve", str(directory)],
                                   stdout=log, stderr=subprocess.STDOUT)
    (directory / "server.pid").write_text(str(process.pid))
    deadline = time.monotonic() + PROBE_SECONDS
    while not (directory / "endpoint.json").exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("Echo server failed: " + (directory / "server.log").read_text())
        time.sleep(1)


def download_artifact(directory, peer, prefix):
    name = f"{prefix}-{peer}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    target = directory / prefix / peer
    deadline = time.monotonic() + RENDEZVOUS_SECONDS
    while time.monotonic() < deadline:
        result = subprocess.run([
            "gh", "run", "download", os.environ["GITHUB_RUN_ID"],
            "--repo", os.environ["GITHUB_REPOSITORY"], "--name", name,
            "--dir", str(target),
        ], capture_output=True, text=True, timeout=PROBE_SECONDS)
        if result.returncode == 0:
            return target
        time.sleep(POLL_SECONDS)
    raise TimeoutError(f"No endpoint artifact from {peer}")


def probe(directory, peer):
    target = download_artifact(directory, peer, "endpoint")
    endpoint = json.loads((target / "endpoint.json").read_text())
    endpoint["name"] = peer
    temporary = directory / f"punch-{peer}.tmp"
    temporary.write_text(json.dumps(endpoint))
    temporary.replace(directory / f"punch-{peer}.json")
    address = (endpoint["ip"], endpoint["port"])
    payload = endpoint["token"].encode()

    def attempt(kind):
        deadline = time.monotonic() + PROBE_SECONDS
        errors = set()
        while time.monotonic() < deadline:
            try:
                with socket.socket(socket.AF_INET, kind) as sock:
                    sock.settimeout(IO_TIMEOUT_SECONDS)
                    sock.connect(address)
                    sock.sendall(payload)
                    if sock.recv(BUFFER_BYTES) == payload:
                        return {"reachable": True}
            except OSError as error:
                errors.add(str(error))
        return {"reachable": False, "errors": sorted(errors)}

    with concurrent.futures.ThreadPoolExecutor() as pool:
        tcp = pool.submit(attempt, socket.SOCK_STREAM)
        udp = pool.submit(attempt, socket.SOCK_DGRAM)
        result = {"peer": peer, "tcp": tcp.result(), "udp": udp.result()}
    punched = directory / f"punched-{peer}.json"
    result["udp_simultaneous_fixed_port"] = json.loads(punched.read_text()) if punched.exists() else {"reachable": False}
    (directory / f"network-{peer}.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["start", "serve", "probe", "wait"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("peer", nargs="?")
    args = parser.parse_args()
    if args.mode == "wait":
        for peer in ["mac-intel", "mac-arm", "windows"]:
            download_artifact(args.directory, peer, "native-feasibility")
    elif args.mode == "probe":
        probe(args.directory, args.peer)
    else:
        globals()[args.mode](args.directory)
