"""
NervePing local server.

Serves the static dashboard and a small JSON API used by the frontend:

    GET  /api/status          -> current sensitivity + detector state
    GET  /api/analyze         -> run the analysis pipeline (sample capture)
    POST /api/analyze         -> same as above
    GET  /api/scan?target=... -> resolve + port-scan a host
    POST /api/scan            -> {"target": "example.com"}
    POST /api/toggle          -> {"index": 0} flips a detector on/off
    POST /api/sensitivity     -> {"value": 0..100}

Only the Python standard library is required.
"""

import json
import math
import os
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT_DIR = Path(__file__).resolve().parent
PYTHON_DIR = ROOT_DIR / "python"

if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from nerveping_engine import NervePingEngine  # noqa: E402

STATE_LOCK = threading.Lock()
STATE = {
    "sensitivity": 60,
    "modules": [
        {"name": "C2 Beaconing", "tech": "T1071.001 • IAT CV", "runtime": "17:12:48", "fps": 915, "on": 1, "cat": "live_traffic", "tag": "mitre"},
        {"name": "TLS JA3 & SNI", "tech": "T1573.002 • TLS JA3", "runtime": "08:14:22", "fps": 640, "on": 1, "cat": "pcap_forensics", "tag": "mitre"},
        {"name": "DGA Scorer", "tech": "T1568.002 • N-gram Entropy", "runtime": "05:40:10", "fps": 320, "on": 1, "cat": "live_traffic", "tag": "ml"},
        {"name": "IOC & MISP Lookup", "tech": "T1048 • MISP & Local Intel", "runtime": "23:59:02", "fps": 185, "on": 1, "cat": "pcap_forensics", "tag": "ml"},
        {"name": "HTTP / FTP Extractor", "tech": "T1071.001 • Stream Parser", "runtime": "12:04:15", "fps": 410, "on": 1, "cat": "pcap_forensics", "tag": "mitre"},
        {"name": "OT / ICS Attacks", "tech": "T0855 • Modbus / DNP3", "runtime": "00:00:00", "fps": 0, "on": 1, "cat": "live_traffic", "tag": "mitre"},
    ],
    "last_analysis": None,
}


def _snapshot_state():
    """Return a shallow-but-safe copy of the shared state."""
    with STATE_LOCK:
        return {
            "sensitivity": STATE["sensitivity"],
            "modules": [dict(m) for m in STATE["modules"]],
            "last_analysis": STATE["last_analysis"],
        }


def run_pcap_analysis():
    """Run analysis using the unified NervePingEngine."""
    with STATE_LOCK:
        sensitivity = STATE["sensitivity"]
        modules = [dict(m) for m in STATE["modules"]]

    engine = NervePingEngine(sensitivity=sensitivity)
    report = engine.analyze(active_modules=modules)
    result = report.to_dict()
    with STATE_LOCK:
        STATE["last_analysis"] = result
    return result


def run_target_scan(target, modules=None):
    with STATE_LOCK:
        sensitivity = STATE["sensitivity"]
    engine = NervePingEngine(sensitivity=sensitivity)
    return engine.scan_target(target, active_modules=modules)


class NervePingHandler(SimpleHTTPRequestHandler):
    server_version = "NervePing/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT_DIR), **kwargs)

    def end_headers(self):
        # Always serve the freshest dashboard/API data to the local browser.
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        # Allow the dashboard to be opened directly from disk (file://) or
        # another local origin and still reach the scan API.
        self.send_header("Access-Control-Allow-Origin", "*")
        if self.command == "OPTIONS":
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
        super().end_headers()

    def do_OPTIONS(self):
        # CORS preflight (needed for the POST /api/scan with a JSON body).
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ------------------------------------------------------------------ utils
    def _send_json(self, payload, code=200):
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Client navigated away; nothing left to do.
            pass

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8")) or {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def _query(self):
        return parse_qs(urlparse(self.path).query)

    def _not_found(self):
        self._send_json({"ok": False, "error": "Not found"}, 404)

    def _server_error(self, exc):
        self._send_json({"ok": False, "error": f"Server error: {exc}"}, 500)

    # -------------------------------------------------------------------- GET
    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/status":
            self._send_json(_snapshot_state())
            return

        if parsed.path == "/api/analyze":
            try:
                self._send_json(run_pcap_analysis())
            except Exception as exc:  # keep the API JSON-shaped on failure
                self._server_error(exc)
            return

        if parsed.path == "/api/scan":
            target = (self._query().get("target") or [""])[0]
            if not str(target).strip():
                self._send_json({"ok": False, "status": "error", "error": "Missing 'target' query parameter"}, 400)
                return
            try:
                self._send_json(run_target_scan(target))
            except Exception as exc:
                self._server_error(exc)
            return

        if parsed.path.startswith("/api/"):
            self._not_found()
            return

        if parsed.path == "/":
            self.path = "/index.html"
        return super().do_GET()

    # ------------------------------------------------------------------- POST
    def do_POST(self):
        parsed = urlparse(self.path)
        body = self._read_json()

        if parsed.path == "/api/toggle":
            idx = body.get("index")
            if isinstance(idx, bool) or not isinstance(idx, int):
                self._send_json({"ok": False, "error": "Invalid module index"}, 400)
                return
            with STATE_LOCK:
                if not (0 <= idx < len(STATE["modules"])):
                    self._send_json({"ok": False, "error": "Invalid module index"}, 400)
                    return
                module = STATE["modules"][idx]
                module["on"] = 0 if module["on"] else 1
                modules = [dict(m) for m in STATE["modules"]]
            self._send_json({"ok": True, "module": module, "modules": modules})
            return

        if parsed.path == "/api/sensitivity":
            try:
                value = float(body.get("value"))
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "value must be a number"}, 400)
                return
            if not math.isfinite(value):
                self._send_json({"ok": False, "error": "value must be a finite number"}, 400)
                return
            with STATE_LOCK:
                STATE["sensitivity"] = max(0, min(100, int(round(value))))
                sensitivity = STATE["sensitivity"]
            self._send_json({"ok": True, "sensitivity": sensitivity})
            return

        if parsed.path == "/api/analyze":
            try:
                self._send_json(run_pcap_analysis())
            except Exception as exc:
                self._server_error(exc)
            return

        if parsed.path == "/api/scan":
            target = str(body.get("target", "")).strip()
            if not target:
                self._send_json({"ok": False, "status": "error", "error": "Empty target"}, 400)
                return
            modules = body.get("modules")
            if modules is not None and not isinstance(modules, list):
                self._send_json({"ok": False, "status": "error", "error": "modules must be a list"}, 400)
                return
            try:
                self._send_json(run_target_scan(target, modules))
            except Exception as exc:
                self._server_error(exc)
            return

        self._not_found()


class NervePingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    try:
        port = int(os.environ.get("NERVEPING_PORT", "8080"))
    except ValueError:
        print("NERVEPING_PORT must be a number (for example 8080).", flush=True)
        raise SystemExit(1)
    try:
        server = NervePingHTTPServer(("127.0.0.1", port), NervePingHandler)
    except OSError as exc:
        print(f"Could not start NervePing on port {port}: {exc}", flush=True)
        print(f"Another process may already be using port {port}. "
              f"Stop it or run: set NERVEPING_PORT=8090 && python server.py", flush=True)
        raise SystemExit(1)

    print(f"NervePing server running at http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
