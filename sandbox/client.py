"""
Client the BOT uses to talk to the sandbox.

SANDBOX_MODE=vm     (default) send to the analyzer inside the QEMU VM over
                    http://127.0.0.1:8088 — the file never touches the host disk.
SANDBOX_MODE=local  DEVELOPMENT ONLY: run the static file analyzer in a
                    separate, time-limited subprocess on the host. URL
                    inspection is refused in this mode (it would contact the
                    attacker's server from your own machine).
SANDBOX_MODE=process  CLOUD servers without KVM (Render, Koyeb...): every analysis
                    (file, link, Telegram channel, screenshot) runs in its own
                    short-lived process with hard limits (memory, CPU time, file
                    size, open files, no core dumps) in an empty temp directory.
                    Weaker than a VM, but the server is a disposable container,
                    not your own computer.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

import requests

HERE = pathlib.Path(__file__).resolve().parent


def _limits(cap_address_space: bool = True):
    """Resource limits for one analysis process (POSIX only)."""
    import resource
    lim = [(resource.RLIMIT_CPU, 60), (resource.RLIMIT_FSIZE, 50 * 1024 * 1024), (resource.RLIMIT_NOFILE, 64),
           (resource.RLIMIT_CORE, 0)]
    if cap_address_space:   # OCR's math libraries reserve huge address space they never use -> watched by RSS instead
        lim.append((resource.RLIMIT_AS, int(os.environ.get("SANDBOX_MEM_MB", "300")) * 1024 * 1024))
    for res, val in lim:
        try:
            resource.setrlimit(res, (val, val))
        except (ValueError, OSError):
            pass
    os.setsid()


def _rss_mb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as f:
            return int(f.read().split("VmRSS:")[1].split()[0]) // 1024
    except (OSError, IndexError, ValueError):
        return 0


def _run_process(kind: str, data: bytes, *args, timeout=150) -> dict:
    """Run one analysis in a throw-away process. When it exits, ALL its memory is returned to the system."""
    import threading
    import time
    is_ocr = kind == "image"
    max_rss = int(os.environ.get("OCR_MEM_MB" if is_ocr else "SANDBOX_MEM_MB", "330" if is_ocr else "300"))
    with tempfile.TemporaryDirectory(prefix="scan-") as tmp:   # temp files are deleted right after
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "TMPDIR": tmp, "LANG": "C.UTF-8",
               "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}
        env.update({k: v for k, v in os.environ.items() if k.startswith("OCR_")})
        p = subprocess.Popen([sys.executable, "-I", str(HERE / "analyzer" / "run_one.py"), kind, *args],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp, env=env,
                             preexec_fn=lambda: _limits(cap_address_space=not is_ocr))
        killed = {"why": None}

        def watchdog():                    # kill the process if its REAL memory goes over the limit
            t0 = time.time()
            while p.poll() is None:
                if _rss_mb(p.pid) > max_rss:
                    killed["why"] = f"used more than {max_rss} MB"
                    p.kill()
                elif time.time() - t0 > timeout:
                    killed["why"] = "took too long"
                    p.kill()
                time.sleep(0.05)
        w = threading.Thread(target=watchdog, daemon=True)
        w.start()
        out, err = p.communicate(input=data)
        w.join(1)
    del data
    if killed["why"]:
        return {"error": f"analysis stopped: it {killed['why']}"}
    if p.returncode != 0:
        import logging
        logging.getLogger("sandbox").warning("analysis '%s' failed:\n%s", kind, err.decode(errors="replace")[-2500:])
        tail = err.decode(errors="replace").strip().splitlines()[-1:] or ["killed"]
        return {"error": f"analysis process failed ({tail[0][:120]})"}
    try:
        return json.loads(out.decode())
    except ValueError:
        return {"error": "analysis returned no result"}


import threading as _threading

# heavy analyses (files, screenshots) run one at a time, so their memory never stacks up on a 512 MB server
HEAVY = _threading.Semaphore(int(os.environ.get("SANDBOX_HEAVY_PARALLEL", "1")))


class SandboxClient:
    def __init__(self, mode=None, url=None, token=None):
        self.mode = (mode or os.environ.get("SANDBOX_MODE", "vm")).lower()
        self.url = (url or os.environ.get("SANDBOX_URL", "http://127.0.0.1:8088")).rstrip("/")
        tok_file = HERE / "vm" / ".token"
        self.token = token or os.environ.get("SANDBOX_TOKEN") or (tok_file.read_text().strip() if tok_file.exists() else "")

    def available(self) -> bool:
        if self.mode in ("local", "process"):
            return True
        try:
            return requests.get(self.url + "/health", timeout=2).ok
        except requests.RequestException:
            return False

    def analyze_file(self, data: bytes, filename: str) -> dict:
        if self.mode == "process":
            with HEAVY:
                r = _run_process("file", data, filename)
            r["mode"] = "isolated process on the server"
            return r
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
        out["mode"] = os.environ.get("SANDBOX_LABEL", "virtual machine")
        return out

    def analyze_image(self, data: bytes) -> dict:
        """OCR a screenshot. In the VM by default; local mode runs it in a separate process on the host."""
        if self.mode == "process":
            with HEAVY:
                return _run_process("image", data, timeout=180)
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
        if self.mode == "process":
            return _run_process("telegram", url.encode(), timeout=60)
        if self.mode == "local":
            return {"url": url, "error": "Telegram channel inspection only runs inside the VM"}
        r = requests.post(self.url + "/analyze/telegram", json={"url": url}, timeout=60, headers={"X-Sandbox-Token": self.token})
        return r.json()

    def analyze_url(self, url: str) -> dict:
        if self.mode == "process":
            r = _run_process("url", url.encode(), timeout=120)
            r["mode"] = "isolated process on the server"
            return r
        if self.mode == "local":
            return {"error": "URL inspection only runs inside the VM (start it with sandbox/vm/start_vm.sh)"}
        r = requests.post(self.url + "/analyze/url", json={"url": url}, timeout=120, headers={"X-Sandbox-Token": self.token})
        out = r.json()
        out["mode"] = os.environ.get("SANDBOX_LABEL", "virtual machine")
        return out
