"""Expose test orchestration to the Actions transport without copying host code."""
import json
import os
from pathlib import Path
import sys

from native_host import NativeHost

host = NativeHost(Path(os.environ["PROBE_DIR"]))
closed = False
try:
    for line in sys.stdin:
        request = json.loads(line)
        try:
            operation = request["operation"]
            if operation == "start":
                value = host.start()
            elif operation == "enroll":
                value = host.enroll(request["value"])
            elif operation == "close":
                host.close()
                closed = True
                value = host.assertions
            else:
                raise ValueError("Unknown native test orchestration operation")
            print(json.dumps({"value": value}), flush=True)
        except Exception as error:
            print(json.dumps({"error": str(error)}), flush=True)
        if closed:
            break
finally:
    if not closed:
        host.close()
