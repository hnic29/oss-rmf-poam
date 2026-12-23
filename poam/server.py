"""Read-only REST API + dashboard. Replaces API Gateway + Lambda + the public S3 site."""
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import outputs, store

DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"


def summary(poams):
    active = [p for p in poams if p["status"] in ("OPEN", "IN_PROGRESS")]
    return {"total": len(poams), "active": len(active), "overdue": sum(p["overdue"] for p in active),
            "by_status": Counter(p["status"] for p in poams),
            "active_by_risk": Counter(p["risk_rating"] for p in active)}


class Handler(BaseHTTPRequestHandler):
    db_path = None

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        db = store.connect(self.db_path)
        try:
            if url.path == "/":
                return self._send(200, "text/html; charset=utf-8", DASHBOARD.read_bytes())
            if url.path == "/api/poams":
                return self._json(store.rows(db, q.get("status"), q.get("risk")))
            if url.path == "/api/summary":
                return self._json(summary(store.rows(db)))
            if url.path == "/api/history":
                return self._json(store.history(db))
            if url.path == "/api/export.csv":
                return self._send(200, "text/csv; charset=utf-8", outputs.to_csv(store.rows(db)).encode())
            if url.path == "/api/export.oscal.json":
                return self._json(outputs.to_oscal(store.rows(db)))
            self._json({"error": "route not found"}, 404)
        except ValueError as e:
            self._json({"error": str(e)}, 400)
        finally:
            db.close()

    def _json(self, obj, code=200):
        self._send(code, "application/json", json.dumps(obj, indent=2).encode())

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def make_server(db_path=None, host="127.0.0.1", port=8080):
    # shortcut: no authentication, so it binds to localhost by default. POAM data is a list of your
    # weaknesses: put a reverse proxy with auth in front before using --host 0.0.0.0.
    handler = type("H", (Handler,), {"db_path": db_path})
    return ThreadingHTTPServer((host, port), handler)
