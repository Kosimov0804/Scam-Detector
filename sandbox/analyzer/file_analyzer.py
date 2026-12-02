"""
STATIC file analyzer — runs INSIDE the sandbox VM.

It never executes the sample. It parses it and looks for the behaviour that
Telegram scam files actually have:

  APK  (Android)   permissions to read SMS / OTP codes, accessibility-service
                   abuse, device-admin, overlay windows, installing other apps,
                   hard-coded Telegram-bot tokens used to exfiltrate stolen data
                   (very common in fake "payment / delivery / photo" APKs),
                   brand impersonation in package name, debug certificate
  EXE  (Windows)   process-injection / keylogging / downloader APIs, packed
                   (high-entropy / UPX) sections, no digital signature,
                   Telegram/Discord exfiltration endpoints
  any              file type vs. extension mismatch ("photo.jpg.exe"),
                   double extensions, password-protected archives, nested
                   executables inside archives, scripts with obfuscated
                   PowerShell, Office macros, PDF JavaScript

Why inside a VM? Parsers (zip, dex, PE) have had memory-corruption bugs;
a malicious file crafted against a parser could compromise the machine that
parses it. In the VM, that machine is disposable (qemu -snapshot).

Usage (inside VM or for local testing):  python file_analyzer.py <file>
"""
import hashlib
import io
import json
import math
import re
import sys
import zipfile

MAX_NESTED = 2
TG_BOT_TOKEN_RE = re.compile(rb"\b\d{8,10}:AA[A-Za-z0-9_-]{30,40}\b")
TG_API_RE = re.compile(rb"api\.telegram\.org/bot", re.I)
DISCORD_HOOK_RE = re.compile(rb"discord(?:app)?\.com/api/webhooks/", re.I)
URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,200}")
PS_OBF_RE = re.compile(rb"(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{40,}|FromBase64String|IEX\s*\(|Invoke-Expression|DownloadString)", re.I)

APK_PERMS = {  # permission -> (score, human explanation)
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (4, "can control the screen and read everything you type (accessibility abuse)"),
    "android.permission.RECEIVE_SMS": (3, "can read incoming SMS — steals bank / Telegram login codes"),
    "android.permission.READ_SMS": (3, "can read all your SMS messages"),
    "android.permission.SEND_SMS": (3, "can send SMS from your phone (paid numbers, spreading itself)"),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (3, "reads all notifications — including one-time codes"),
    "android.permission.BIND_DEVICE_ADMIN": (3, "requests device-admin rights (hard to uninstall, can lock the phone)"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (2, "can install other apps (dropper)"),
    "android.permission.SYSTEM_ALERT_WINDOW": (2, "can draw over other apps (fake bank login screens)"),
    "android.permission.READ_CALL_LOG": (1, "reads your call history"),
    "android.permission.CALL_PHONE": (1, "can make phone calls"),
    "android.permission.READ_CONTACTS": (1, "reads your contacts (spreads to friends)"),
    "android.permission.RECORD_AUDIO": (1, "can record audio"),
    "android.permission.CAMERA": (1, "can use the camera"),
    "android.permission.READ_PHONE_STATE": (1, "reads phone number / IMEI"),
    "android.permission.READ_PHONE_NUMBERS": (1, "reads your phone number"),
    "android.permission.ACCESS_FINE_LOCATION": (1, "tracks precise location"),
    "android.permission.QUERY_ALL_PACKAGES": (1, "lists installed apps (looks for banking apps)"),
    "android.permission.RECEIVE_BOOT_COMPLETED": (1, "starts automatically when the phone boots"),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (1, "tries to run forever in background"),
}
BRANDS = ("telegram", "whatsapp", "payme", "click", "uzum", "humo", "uzcard", "kapital", "sber", "google", "bank",
          "delivery", "post", "mygov", "soliq", "instagram", "youtube", "tiktok", "aloqa", "beeline", "ucell", "mobiuz")
OFFICIAL_PKG_PREFIX = ("org.telegram.", "com.whatsapp", "uz.dida.payme", "air.com.ssdsoftwaresolutions.clickuz",
                       "uz.uzum.", "com.google.", "com.instagram.", "com.zhiliaoapp.musically")
PE_APIS = {
    b"VirtualAllocEx": (2, "allocates memory in other processes (code injection)"),
    b"WriteProcessMemory": (2, "writes into other processes (code injection)"),
    b"CreateRemoteThread": (3, "starts code inside other processes (injection)"),
    b"NtUnmapViewOfSection": (3, "process hollowing"),
    b"SetWindowsHookExA": (2, "keyboard/mouse hooks (keylogger)"),
    b"SetWindowsHookExW": (2, "keyboard/mouse hooks (keylogger)"),
    b"GetAsyncKeyState": (2, "reads key presses (keylogger)"),
    b"URLDownloadToFileA": (2, "downloads more files from the internet"),
    b"URLDownloadToFileW": (2, "downloads more files from the internet"),
    b"InternetOpenUrlA": (1, "connects to the internet"),
    b"WinHttpOpen": (1, "connects to the internet"),
    b"CryptEncrypt": (1, "encrypts data (ransomware uses this)"),
    b"IsDebuggerPresent": (1, "checks for debuggers (anti-analysis)"),
    b"CheckRemoteDebuggerPresent": (1, "checks for debuggers (anti-analysis)"),
    b"AdjustTokenPrivileges": (1, "tries to gain more privileges"),
    b"CryptUnprotectData": (3, "decrypts saved browser passwords/cookies (stealer)"),
}
STEALER_STRINGS = (rb"\Google\Chrome\User Data", rb"Login Data", rb"wallet.dat", rb"\Telegram Desktop\tdata",
                   rb"Local State", rb"\Exodus\exodus.wallet", rb"Software\Microsoft\Windows\CurrentVersion\Run")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def sniff_type(data: bytes, name: str) -> str:
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile:
            return "zip"
        if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
            return "apk"
        if any(n.endswith(".apk") for n in names) and name.lower().endswith((".xapk", ".apks")):
            return "xapk"
        if "[Content_Types].xml" in names:
            return "office"
        return "zip"
    if data[:4] == b"Rar!":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"   # old .doc/.xls (macros)
    if data[:4] == b"dex\n":
        return "dex"
    if data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:4] in (b"GIF8", b"RIFF"):
        return "image"
    try:
        data[:4096].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


EXT_FOR_TYPE = {"pe": (".exe", ".dll", ".scr", ".msi", ".com", ".sys"), "apk": (".apk",), "xapk": (".xapk", ".apks"),
                "pdf": (".pdf",), "image": (".jpg", ".jpeg", ".png", ".gif", ".webp"),
                "zip": (".zip", ".jar"), "office": (".docx", ".xlsx", ".pptx", ".docm", ".xlsm")}


class Report:
    def __init__(self):
        self.score, self.findings, self.info = 0, [], {}

    def add(self, score, text):
        self.score += score
        self.findings.append({"score": score, "finding": text})


# ---------------------------------------------------------------------------
def analyze_apk(data: bytes, r: Report):
    try:
        from loguru import logger
        logger.remove()
    except Exception:
        pass
    try:
        from androguard.core.apk import APK
    except ImportError:
        r.info["apk_parser"] = "androguard not installed — string scan only"
        return
    try:
        a = APK(data, raw=True)
    except Exception as e:
        r.add(2, f"APK is malformed / cannot be parsed ({type(e).__name__}) — often deliberate to break analysis tools")
        return
    pkg = a.get_package() or ""
    perms = sorted(set(a.get_permissions() or []))
    r.info.update({"package": pkg, "app_name": _safe(a.get_app_name), "permissions": perms,
                   "min_sdk": _safe(a.get_min_sdk_version), "services": len(a.get_services() or []),
                   "receivers": len(a.get_receivers() or [])})
    for p in perms:
        if p in APK_PERMS:
            s, why = APK_PERMS[p]
            r.add(s, f"permission {p.split('.')[-1]}: {why}")
    low = pkg.lower() + " " + str(r.info.get("app_name", "")).lower()
    brand = next((b for b in BRANDS if b in low), None)
    if brand and not pkg.startswith(OFFICIAL_PKG_PREFIX):
        r.add(3, f"pretends to be '{brand}' but is not the official app (package {pkg})")
    try:
        certs = a.get_certificates()
        if not certs:
            r.add(2, "APK is not signed")
        else:
            subj = certs[0].subject.human_friendly
            r.info["certificate"] = subj
            if "Android Debug" in subj:
                r.add(2, "signed with a DEBUG certificate (not published through Google Play)")
    except Exception:
        pass
    for svc in a.get_services() or []:
        if "accessib" in svc.lower():
            r.add(1, f"declares accessibility service {svc}")
    if len(perms) >= 15:
        r.add(1, f"requests a lot of permissions ({len(perms)})")


def _safe(f):
    try:
        return f()
    except Exception:
        return None


def analyze_pe(data: bytes, r: Report):
    for api, (s, why) in PE_APIS.items():
        if api in data:
            r.add(s, f"uses {api.decode()}: {why}")
    for sig in STEALER_STRINGS:
        if sig in data:
            r.add(3, f"references {sig.decode(errors='replace')} — typical of password/session stealers")
    try:
        import pefile
    except ImportError:
        r.info["pe_parser"] = "pefile not installed — string scan only"
        return
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:
        r.add(2, f"PE header is malformed ({type(e).__name__})")
        return
    r.info["machine"] = hex(pe.FILE_HEADER.Machine)
    r.info["compiled"] = pe.FILE_HEADER.TimeDateStamp
    r.info["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        e = s.get_entropy()
        secs.append({"name": name, "entropy": round(e, 2), "size": s.SizeOfRawData})
        if name.upper().startswith("UPX"):
            r.add(2, f"packed with UPX (section {name}) — hides real code")
        elif e > 7.2 and s.SizeOfRawData > 4096:
            r.add(2, f"section {name} is encrypted/packed (entropy {e:.2f})")
    r.info["sections"] = secs
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
    if sec_dir.Size == 0:
        r.add(1, "not digitally signed")
    else:
        r.info["signed"] = True
    n_imports = sum(len(e.imports) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
    r.info["imports"] = n_imports
    if n_imports < 5:
        r.add(2, f"almost no imported functions ({n_imports}) — typical for packed malware")
    if hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR") or b"mscoree.dll" in data.lower():
        r.info["dotnet"] = True


def analyze_archive(data: bytes, r: Report, depth: int):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        r.add(1, "corrupted archive")
        return
    members = z.infolist()
    r.info["archive_members"] = [m.filename for m in members[:50]]
    if any(m.flag_bits & 0x1 for m in members):
        r.add(3, "PASSWORD-PROTECTED archive — a classic trick to stop antivirus from scanning it")
    for m in members[:50]:
        lower = m.filename.lower()
        if lower.endswith((".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".lnk", ".apk", ".msi", ".hta")):
            r.add(2, f"archive contains executable {m.filename}")
        if m.flag_bits & 0x1 or m.file_size > 30_000_000 or depth >= MAX_NESTED:
            continue
        if lower.endswith((".exe", ".dll", ".scr", ".apk", ".zip", ".jar", ".js", ".ps1", ".bat", ".vbs")):
            try:
                sub = analyze_bytes(z.read(m), m.filename, depth + 1)
                if sub["score"]:
                    r.add(sub["score"], f"inside {m.filename}: " + "; ".join(f["finding"] for f in sub["findings"][:4]))
            except Exception:
                pass
    if r.info.get("archive_members") and len(members) > 10_000:
        r.add(2, "zip bomb-like number of files")


def analyze_bytes(data: bytes, name: str = "sample", depth: int = 0) -> dict:
    r = Report()
    ftype = sniff_type(data, name)
    lname = name.lower()
    r.info.update({"name": name, "size": len(data), "type": ftype, "entropy": round(entropy(data[:2_000_000]), 3),
                   "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest()})

    # extension tricks
    parts = lname.split(".")
    if len(parts) >= 3 and parts[-2] in ("pdf", "jpg", "jpeg", "png", "doc", "docx", "mp4", "txt", "xlsx") and ftype in ("pe", "apk"):
        r.add(4, f"double extension '{name}' hides that this is a program")
    expected = EXT_FOR_TYPE.get(ftype)
    if expected and not lname.endswith(expected) and ftype in ("pe", "apk", "xapk"):
        r.add(4, f"file says '{name}' but is really a {ftype.upper()} program")
    if "‮" in name:
        r.add(4, "right-to-left override character in file name (disguised extension)")

    if ftype in ("pe", "apk", "xapk", "elf", "dex"):
        r.add(1, f"this is an executable program ({ftype.upper()}) — only install software from official stores")

    # exfiltration endpoints (stolen data sent to the attacker's Telegram bot / Discord)
    blob = data
    if ftype in ("apk", "xapk", "zip", "office"):
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            blob = b"".join(z.read(n) for n in z.namelist() if n.endswith((".dex", ".xml", ".json", ".js", ".properties", ".bin"))
                            and z.getinfo(n).file_size < 40_000_000 and not z.getinfo(n).flag_bits & 0x1)
        except Exception:
            pass
    tokens = {t.decode()[:14] + "…" for t in TG_BOT_TOKEN_RE.findall(blob)}
    if tokens:
        r.add(5, "contains a hard-coded Telegram BOT TOKEN — stolen SMS/codes are sent to the attacker's bot")
        r.info["telegram_bot_tokens"] = sorted(tokens)
    elif TG_API_RE.search(blob):
        r.add(3, "talks to the Telegram Bot API (common exfiltration channel)")
    if DISCORD_HOOK_RE.search(blob):
        r.add(4, "contains a Discord webhook (common exfiltration channel for stealers)")
    urls = sorted({u.decode(errors="replace") for u in URL_RE.findall(blob)
                   if not re.search(rb"schemas\.android|w3\.org|apache\.org|google\.com|android\.com|xmlpull|ietf\.org|java\.com", u)})
    r.info["embedded_urls"] = urls[:30]

    if ftype == "apk":
        analyze_apk(data, r)
    elif ftype == "xapk":
        analyze_archive(data, r, depth)
    elif ftype == "pe":
        analyze_pe(data, r)
    elif ftype in ("zip",):
        analyze_archive(data, r, depth)
    elif ftype == "office":
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        if any("vbaProject.bin" in n for n in names):
            r.add(3, "Office document with MACROS")
    elif ftype == "ole":
        if b"VBA" in data or b"Macros" in data:
            r.add(3, "legacy Office document with MACROS")
    elif ftype == "pdf":
        for k, s, why in ((b"/JavaScript", 2, "PDF contains JavaScript"), (b"/OpenAction", 1, "PDF runs an action when opened"),
                          (b"/Launch", 3, "PDF tries to launch a program"), (b"/EmbeddedFile", 2, "PDF has embedded files")):
            if k in data:
                r.add(s, why)
    elif ftype == "text":
        if PS_OBF_RE.search(data):
            r.add(4, "obfuscated PowerShell / download-and-execute script")
        if lname.endswith((".bat", ".cmd", ".vbs", ".js", ".ps1", ".hta", ".sh")):
            r.add(2, "script file — runs commands on your computer")
    elif ftype in ("rar", "7z"):
        r.add(1, f"{ftype.upper()} archive — could not look inside; be careful with files inside it")

    verdict = "DANGEROUS" if r.score >= 6 else "SUSPICIOUS" if r.score >= 3 else "LOW_RISK"
    return {"verdict": verdict, "score": r.score, "findings": sorted(r.findings, key=lambda f: -f["score"]), "info": r.info}


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, "rb") as f:
        print(json.dumps(analyze_bytes(f.read(), path.rsplit("/", 1)[-1]), indent=1, default=str))
