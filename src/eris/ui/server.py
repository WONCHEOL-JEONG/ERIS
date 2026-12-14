"""
Local web console server — stdlib http.server (no framework).

Three jobs only: list/read past engagements (store), run a new engagement (runner),
serve the static frontend. Binds 127.0.0.1 by default, so it is local-only.
"""
from __future__ import annotations

import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .runner import EngagementError, families_catalog, run_engagement
from .store import EngagementStore

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_RUNS_DIR = "out"

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_CONTENT_TYPES = {".html": "text/html", ".css": "text/css", ".js": "text/javascript"}
_MAX_BODY = 1 << 16          # request-body cap (64 KiB)
_BROWSER_DELAY_SEC = 0.6


class ConsoleServer(ThreadingHTTPServer):
    """Server that carries store/runs_dir (the handler reads them via self.server)."""

    def __init__(self, address, runs_dir: Path):
        super().__init__(address, _Handler)
        self.runs_dir = runs_dir
        self.store = EngagementStore(runs_dir)


class _Handler(BaseHTTPRequestHandler):
    server_version = "ERISConsole"

    # --- routing ---
    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._send_static("index.html")
        if path in ("/app.css", "/app.js"):
            return self._send_static(path.lstrip("/"))
        if path == "/api/families":
            return self._send_json(200, families_catalog())
        if path == "/api/engagements":
            return self._send_json(200, self.server.store.list())
        if path.startswith("/api/engagements/") and path.endswith("/report"):
            report = self.server.store.get_report(path[len("/api/engagements/"):-len("/report")])
            if report is None:
                return self._send_json(404, {"error": "report not found"})
            return self._send(200, "text/markdown; charset=utf-8", report.encode("utf-8"))
        if path.startswith("/api/engagements/"):
            data = self.server.store.get(path.rsplit("/", 1)[-1])
            return self._send_json(200, data) if data else self._send_json(404, {"error": "not found"})
        return self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/run":
            return self._send_json(404, {"error": "not found"})
        try:
            data = run_engagement(self._read_json_body(), self.server.runs_dir)
        except EngagementError as e:
            return self._send_json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 — keep the console alive
            return self._send_json(500, {"error": f"internal error: {e}"})
        return self._send_json(200, data)

    # --- request/response helpers ---
    def _read_json_body(self) -> dict:
        length = min(int(self.headers.get("Content-Length") or 0), _MAX_BODY)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise EngagementError("bad request body (not JSON)")

    def _send_json(self, status: int, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def _send_static(self, name: str):
        path = _STATIC_DIR / name
        if not path.is_file():
            return self._send_json(404, {"error": "static not found"})
        ctype = _CONTENT_TYPES.get(path.suffix, "application/octet-stream")
        self._send(200, f"{ctype}; charset=utf-8", path.read_bytes())

    def _send(self, status: int, ctype: str, body: bytes):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):   # silence the default stderr access log
        pass


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          runs_dir: str = DEFAULT_RUNS_DIR, open_browser: bool = True) -> int:
    """Start the console server (Ctrl+C to stop)."""
    runs_path = Path(runs_dir)
    runs_path.mkdir(parents=True, exist_ok=True)
    httpd = ConsoleServer((host, port), runs_path)
    url = f"http://{host}:{port}/"
    print(f"ERIS console: {url}  (Ctrl+C to stop, engagements in {runs_path}/)", file=sys.stderr)
    if open_browser:
        threading.Timer(_BROWSER_DELAY_SEC, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.", file=sys.stderr)
    finally:
        httpd.server_close()
    return 0
