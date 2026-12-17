"""Tiny, deliberately boring HTTP servers for the lab.

``ROLE=c2``  plays the attacker's command-and-control endpoint. It returns the
same fixed JSON document to every check-in: no tasks, no payloads, no code.
It exists only so the victim's beacon produces realistic, periodic network
connections for Zeek and beaconhunter to look at.

``ROLE=web`` plays the intranet: a static HTML page whose size varies a little
per hostname, so the browsing noise doesn't look like a beacon.

Both accept GET/HEAD only and refuse everything else.
"""

from __future__ import annotations

import html
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

C2_CHECKIN_PATH = "/api/v1/checkin"
# The entire "C2 protocol": an idle sleep instruction with an empty task list.
C2_RESPONSE = json.dumps({"status": "ok", "sleep": 10, "tasks": []}).encode("utf-8")


def web_page(host: str) -> bytes:
    title = html.escape((host or "intranet").split(":")[0])
    filler = "<p>Nothing to see here - this is a static lab page.</p>\n" * (5 + len(title) % 7) * 4
    return (f"<!doctype html><html><head><title>{title}</title></head>"
            f"<body><h1>{title}</h1>\n{filler}</body></html>\n").encode()


def route(role: str, method: str, path: str, host: str) -> tuple[int, str, bytes]:
    """Pure routing function: (status, content type, body)."""
    if method not in ("GET", "HEAD"):
        return 405, "text/plain", b"method not allowed\n"
    clean = path.split("?", 1)[0]
    if clean == "/healthz":
        return 200, "text/plain", b"ok\n"
    if role == "c2":
        if clean == C2_CHECKIN_PATH:
            return 200, "application/json", C2_RESPONSE
        return 404, "text/plain", b"not found\n"
    return 200, "text/html; charset=utf-8", web_page(host)


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-static/0.1"
    sys_version = ""
    role = "web"

    def _respond(self) -> None:
        status, ctype, body = route(self.role, self.command, self.path, self.headers.get("Host", ""))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond  # noqa: N815 - http.server naming
    do_HEAD = _respond  # noqa: N815
    do_POST = _respond  # noqa: N815
    do_PUT = _respond  # noqa: N815
    do_DELETE = _respond  # noqa: N815

    def log_message(self, format: str, *args: object) -> None:
        sys.stdout.write(f"{self.role} {self.client_address[0]} {format % args}\n")
        sys.stdout.flush()


def main() -> int:
    role = os.environ.get("ROLE", "web")
    if role not in ("web", "c2"):
        print(f"staticserver: ROLE must be 'web' or 'c2', not {role!r}", file=sys.stderr)
        return 2
    port = int(os.environ.get("PORT", "8080"))
    handler = type("RoleHandler", (Handler,), {"role": role})
    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    print(f"{role} listening on :{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
