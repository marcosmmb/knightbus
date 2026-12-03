"""Authenticated, bounded coordination for one native CI run and attempt."""
import hashlib
import hmac
import http.server
from http import HTTPStatus
import ipaddress
import json
import os
import threading

SEED_BYTES = 32
MAX_BODY_BYTES = 1024 * 1024
MAX_ASSERTIONS = 256
MAX_ASSERTION_BYTES = 256
MAX_ERROR_BYTES = 4096
MAX_CONNECTIONS = 4
REQUEST_SECONDS = 10
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def authorization(environment=None):
    environment = os.environ if environment is None else environment
    seed = environment.pop("KNIGHTBUS_NATIVE_TEST_SEED", "")
    if len(seed) != SEED_BYTES * 2 or any(c not in "0123456789abcdefABCDEF" for c in seed):
        raise ValueError("Native CI requires its protected Actions seed")
    repository = environment["GITHUB_REPOSITORY"]
    run, attempt = environment["GITHUB_RUN_ID"], environment["GITHUB_RUN_ATTEMPT"]
    if not repository or "\n" in repository or not run.isascii() or not run.isdecimal() or not attempt.isascii() or not attempt.isdecimal():
        raise ValueError("Invalid native CI run identity")
    context = f"KnightBus native CI v1\n{repository}\n{run}\n{attempt}".encode()
    pair = environment.get("NATIVE_PAIR")
    if pair is not None:
        if pair not in {"mac-windows", "mac-linux", "linux-windows", "linux-linux", "windows-linux", "windows-windows", "mac-mac", "linux-mac", "windows-mac"}:
            raise ValueError("Invalid native CI pair")
        context += ("\n" + pair).encode()
    return "Bearer " + hmac.new(bytes.fromhex(seed), context, hashlib.sha256).hexdigest()


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(REQUEST_SECONDS)
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Coordination:
    def __init__(self, native, config, credential, required, network=TAILNET):
        self.native, self.config = native, config
        self.credential, self.required, self.network = credential, required, network
        self.lock = threading.Lock()
        self.completed = threading.Event()
        self.peer = None
        self.enrolled = False
        self.result = None

    def handler(self):
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass  # Never log request text, headers or credentials.

            def reply(self, value, status=HTTPStatus.OK):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def authorized(self):
                headers = self.headers.get_all("Authorization", [])
                address = ipaddress.ip_address(self.client_address[0])
                if len(headers) != 1 or address not in owner.network or not hmac.compare_digest(headers[0].encode(), owner.credential.encode()):
                    self.reply({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return False
                with owner.lock:
                    if owner.peer is None:
                        owner.peer = address
                    accepted = owner.peer == address
                if not accepted:
                    self.reply({"error": "Unexpected participant"}, HTTPStatus.FORBIDDEN)
                return accepted

            def do_GET(self):
                if not self.authorized(): return
                if self.path == "/config": self.reply(owner.config)
                else: self.reply({"error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)

            def do_POST(self):
                if not self.authorized(): return
                if self.path not in ("/enroll", "/result"):
                    self.reply({"error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)
                    return
                try:
                    lengths = self.headers.get_all("Content-Length", [])
                    if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                        raise ValueError()
                    length = int(lengths[0])
                    if not 0 < length <= MAX_BODY_BYTES: raise ValueError()
                    data = self.rfile.read(length)
                    if len(data) != length: raise ValueError()
                    incoming = json.loads(data.decode("utf-8-sig"))
                    if not isinstance(incoming, dict): raise ValueError()
                    if self.path == "/result":
                        checks = incoming.get("assertions")
                        if set(incoming) - {"passed", "assertions", "error"} or not isinstance(incoming.get("passed"), bool):
                            raise ValueError()
                        error = incoming.get("error")
                        if error is not None and (not isinstance(error, str) or len(error.encode()) > MAX_ERROR_BYTES):
                            raise ValueError()
                        if not isinstance(checks, list) or len(checks) > MAX_ASSERTIONS or not all(isinstance(check, str) and len(check.encode()) <= MAX_ASSERTION_BYTES for check in checks):
                            raise ValueError()
                except (ValueError, UnicodeError, OSError):
                    self.reply({"error": "Invalid request body"}, HTTPStatus.BAD_REQUEST)
                    return
                with owner.lock:
                    if owner.result is not None or (self.path == "/enroll" and owner.enrolled):
                        self.reply({"error": "Already submitted"}, HTTPStatus.CONFLICT)
                        return
                    if self.path == "/result" and not owner.enrolled:
                        self.reply({"error": "Enrollment required"}, HTTPStatus.CONFLICT)
                        return
                    if self.path == "/enroll":
                        try:
                            reply = owner.native.enroll(incoming)
                        except Exception:
                            self.reply({"error": "Enrollment failed"}, HTTPStatus.BAD_REQUEST)
                            return
                        owner.enrolled = True
                        self.reply(reply)
                    else:
                        missing = owner.required.difference(checks)
                        result = dict(incoming, passed=incoming.get("passed") is True and not missing)
                        if missing: result["missing"] = sorted(missing)
                        owner.result = result  # Reserve completion before native cleanup.
                        try:
                            owner.native.close()
                        except Exception:
                            result.update(passed=False, cleanup_error="Native cleanup failed")
                        result["assertions"] = checks + owner.native.assertions
                        owner.completed.set()
                        self.reply(result)
        return Handler
