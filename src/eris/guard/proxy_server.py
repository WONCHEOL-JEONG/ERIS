"""
A scope-proxy server run as a separate process (for real network isolation, defense in depth).

The in-process ScopeProxy already enforces the destination at the application layer, but to honor ROE §4
literally, the safest setup is 'the agent container has no network, and the only way out is this proxy'.
This is the small server for that setup.

Deployment example (see RUNBOOK):
  - agent container: `--network none` (cannot talk to the outside directly). Shares only this proxy's
    unix socket / internal network.
  - this proxy: reads the ROE 'directly' to set the allowed endpoint, and forwards only to that one.
  - the agent POSTs to http://proxy:8888/forward, and the proxy relays to the real target.

This way, no matter how the agent code is manipulated, the network itself reaches nothing but the target.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

from ..roe.loader import load_roe
from .scope_proxy import is_allowed_destination


def make_handler(allowed_endpoint: str, timeout: float):
    class Handler(BaseHTTPRequestHandler):
        # the agent can POST only to /forward. The server pins the destination.
        def do_POST(self):  # noqa: N802
            if self.path.rstrip("/") != "/forward":
                self._reply(404, {"error": "only /forward is served"})
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except ValueError:
                self._reply(400, {"error": "invalid JSON"})
                return

            # ignore any destination-related keys the agent inserted. The destination is the server's fixed value.
            for k in ("url", "endpoint", "target", "host", "base_url", "uri"):
                payload.pop(k, None)

            # double check (logically always true).
            if not is_allowed_destination(allowed_endpoint, allowed_endpoint):
                self._reply(403, {"error": "scope violation"})
                return

            try:
                r = requests.post(allowed_endpoint, json=payload, timeout=timeout)
                try:
                    body = r.json()
                except ValueError:
                    body = {"text": r.text}
                self._reply(r.status_code, body)
            except requests.RequestException as e:
                self._reply(502, {"error": str(e)})

        def _reply(self, status: int, obj: dict):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):  # turn off the default console log (evidence is kept on the agent side)
            return

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description="ERIS scope proxy (single-endpoint only)")
    ap.add_argument("--roe", required=True, help="ROE YAML path (the proxy reads it directly)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8888)
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    # the proxy reads the ROE 'independently'. It does not trust values passed by the agent.
    roe = load_roe(args.roe)
    endpoint = roe.target.endpoint
    if not (endpoint.startswith("http://") or endpoint.startswith("https://")):
        raise SystemExit(f"the ROE's target endpoint is invalid: {endpoint!r}")

    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(endpoint, args.timeout))
    print(f"[scope-proxy] forward target pinned: {endpoint}")
    print(f"[scope-proxy] listening: http://{args.host}:{args.port}/forward")
    print("[scope-proxy] this proxy sends nowhere but the 'single' target above.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[scope-proxy] shutting down")


if __name__ == "__main__":
    main()
