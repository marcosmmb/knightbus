"""Sign and verify Windows artifacts, including NSIS's embedded uninstaller."""
import os
import subprocess
import sys


def run(*args):
    subprocess.run(args, check=True)


def sign(path, certificate, timestamp, command=run):
    command("signtool", "sign", "/sha1", certificate, "/fd", "SHA256",
            "/tr", timestamp, "/td", "SHA256", str(path))
    command("signtool", "verify", "/pa", "/all", str(path))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected the uninstaller path")
    sign(sys.argv[1], os.environ["KNIGHTBUS_SIGN_CERTIFICATE"],
         os.environ["KNIGHTBUS_SIGN_TIMESTAMP"])
