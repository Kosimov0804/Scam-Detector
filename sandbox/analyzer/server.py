"""
Sandbox HTTP API — runs INSIDE the VM as an unprivileged user.

  GET  /health                         -> {"ok": true}
  POST /analyze/file   (raw bytes)     header X-Filename: original name
  POST /analyze/url    {"url": "..."}
  POST /analyze/telegram {"url": ...}  public Telegram channel / post: title, subscribers, recent posts + their links
  POST /analyze/image  (raw bytes)     OCR of a chat screenshot -> text lines + positions + bubble colours

Every request must carry  X-Sandbox-Token: <token>  (shared secret created
by sandbox/vm/create_vm.sh). The host only reaches this port through QEMU's
port forward on 127.0.0.1, nothing else is exposed.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from file_analyzer import analyze_bytes  # noqa: E402

TOKEN = os.environ.get("SANDBOX_TOKEN", "")
MAX_BODY = 50_000_000
LOCK = threading.Semaphore(2)  # at most 2 analyses at once (VM has little RAM)


class H(BaseHTTPRequestHandler):
    server_version = "sandbox/1.0"

    def _send(self, code, obj):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        if TOKEN and self.headers.get("X-Sandbox-Token") != TOKEN:
            self._send(401, {"error": "bad token"})
            return False
        return True

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True, "vm": os.uname().nodename})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return
        n = int(self.headers.get("Content-Length", 0))
        if n > MAX_BODY:
            return self._send(413, {"error": "file too large"})
        body = self.rfile.read(n)
        with LOCK:
            try:
                if self.path == "/analyze/file":
                    name = self.headers.get("X-Filename", "sample")[:200]
                    return self._send(200, analyze_bytes(body, name))
                if self.path == "/analyze/image":
                    from image_ocr import ocr_image
                    return self._send(200, ocr_image(body))
                if self.path == "/analyze/telegram":
                    from url_inspector import inspect_telegram
                    return self._send(200, inspect_telegram(json.loads(body)["url"]))
                if self.path == "/analyze/url":
                    from url_inspector import inspect_url
                    return self._send(200, inspect_url(json.loads(body)["url"]))
            except Exception as e:  # never crash the service on a weird sample
                return self._send(500, {"error": f"{type(e).__name__}: {e}"})
        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    port = int(os.environ.get("SANDBOX_PORT", "8088"))
    host = os.environ.get("SANDBOX_BIND", "0.0.0.0")
    print(f"sandbox analyzer listening on {host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), H).serve_forever()
