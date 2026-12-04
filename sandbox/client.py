"""
Client the BOT uses to talk to the sandbox.

SANDBOX_MODE=vm     (default) send to the analyzer inside the QEMU VM over
                    http://127.0.0.1:8088 — the file never touches the host disk.
SANDBOX_MODE=local  DEVELOPMENT ONLY: run the static file analyzer in a
                    separate, time-limited subprocess on the host. URL
                    inspection is refused in this mode (it would contact the
                    attacker's server from your own machine).
"""
import json
import os
import pathlib
import subprocess
import sys

import requests

HERE = pathlib.Path(__file__).resolve().parent


class SandboxClient:
    def __init__(self, mode=None, url=None, token=None):
        self.mode = (mode or os.environ.get("SANDBOX_MODE", "vm")).lower()
        self.url = (url or os.environ.get("SANDBOX_URL", "http://127.0.0.1:8088")).rstrip("/")
        tok_file = HERE / "vm" / ".token"
        self.token = token or os.environ.get("SANDBOX_TOKEN") or (tok_file.read_text().strip() if tok_file.exists() else "")

    def available(self) -> bool:
        if self.mode == "local":
            return True
        try:
            return requests.get(self.url + "/health", timeout=2).ok
        except requests.RequestException:
            return False

    def analyze_file(self, data: bytes, filename: str) -> dict:
        if self.mode == "local":
            p = subprocess.run([sys.executable, "-I", "-c",
                                "import sys,json; sys.path.insert(0, sys.argv[1]); from file_analyzer import analyze_bytes;"
                                "print(json.dumps(analyze_bytes(sys.stdin.buffer.read(), sys.argv[2]), default=str))",
                                str(HERE / "analyzer"), filename],
                               input=data, capture_output=True, timeout=120)
            if p.returncode:
                return {"error": p.stderr.decode()[-300:]}
            r = json.loads(p.stdout)
            r["mode"] = "local (development)"
            return r
        r = requests.post(self.url + "/analyze/file", data=data, timeout=180,
                          headers={"X-Filename": filename.encode("ascii", "replace").decode(), "X-Sandbox-Token": self.token})
        out = r.json()
        out["mode"] = "virtual machine"
        return out

    def analyze_image(self, data: bytes) -> dict:
        """OCR a screenshot. In the VM by default; local mode runs it in a separate process on the host."""
        if self.mode == "local":
            p = subprocess.run([sys.executable, "-I", "-c",
                                "import sys,json,logging; logging.disable(50); sys.path.insert(0, sys.argv[1]); from image_ocr import ocr_image;"
                                "print(json.dumps(ocr_image(sys.stdin.buffer.read())))",
                                str(HERE / "analyzer")], input=data, capture_output=True, timeout=180)
            if p.returncode:
                return {"error": p.stderr.decode()[-300:]}
            return json.loads(p.stdout.decode().strip().splitlines()[-1])
        r = requests.post(self.url + "/analyze/image", data=data, timeout=180, headers={"X-Sandbox-Token": self.token})
        return r.json()

    def analyze_telegram(self, url: str) -> dict:
        """Read a public Telegram channel / post page inside the VM (title, subscribers, posts, links)."""
        if self.mode == "local":
            return {"url": url, "error": "Telegram channel inspection only runs inside the VM"}
        r = requests.post(self.url + "/analyze/telegram", json={"url": url}, timeout=60, headers={"X-Sandbox-Token": self.token})
        return r.json()

    def analyze_url(self, url: str) -> dict:
        if self.mode == "local":
            return {"error": "URL inspection only runs inside the VM (start it with sandbox/vm/start_vm.sh)"}
        r = requests.post(self.url + "/analyze/url", json={"url": url}, timeout=120, headers={"X-Sandbox-Token": self.token})
        out = r.json()
        out["mode"] = "virtual machine"
        return out
