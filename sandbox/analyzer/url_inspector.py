"""
URL inspector — runs INSIDE the sandbox VM (it actually contacts the link,
so it must never run on the host).

For a link it:
  * follows redirects one by one (shorteners hide the real site)
  * records final domain, HTTP status, content type
  * if the link DOWNLOADS a file (APK/EXE/ZIP) -> downloads it (max 30 MB) into
    memory and runs file_analyzer on it
  * if it is a web page -> looks for credential-harvesting forms: password,
    phone number, card number / CVV, SMS/login code fields, fake "Telegram
    login" or "vote for my friend" pages, JavaScript / meta redirects
JavaScript is NOT executed (no browser) — keeps the VM simple and safe.
"""
import re
import socket
import ipaddress
from urllib.parse import urljoin, urlparse

import requests

from file_analyzer import analyze_bytes

UA = "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
MAX_HTML = 2_000_000
MAX_FILE = 30_000_000
DOWNLOAD_TYPES = ("application/vnd.android.package-archive", "application/x-msdownload", "application/octet-stream",
                  "application/zip", "application/x-zip-compressed", "application/java-archive", "application/x-msdos-program",
                  "application/x-rar", "application/vnd.rar", "application/x-7z-compressed")
# Patterns are matched ONLY against form fields (<input>, <label>, <select>, <textarea>),
# not the whole page — otherwise any page that merely MENTIONS "otp" or "card" is flagged.
# A password field alone is normal on real sites, so it scores low; combinations add up.
FORM_FIELD_RE = re.compile(r"<(?:input|select|textarea)\b[^>]*>|<label\b[^>]*>.*?</label>", re.I | re.S)
FIELD_PATTERNS = {
    "password": (re.compile(r"type=[\"']?password", re.I), 2, "page asks for a PASSWORD"),
    "phone": (re.compile(r"type=[\"']?tel\b|\bphone\b|telefon|номер телефона", re.I), 1, "page asks for your PHONE NUMBER"),
    "card": (re.compile(r"card[_ -]?num|\bcvv\b|\bcvc\b|cc-number|cc-csc|karta raqami|номер карты", re.I), 3, "page asks for BANK CARD details"),
    "code": (re.compile(r"sms[_ -]?code|verification[_ -]?code|login[_ -]?code|\botp\b|one-time-code|tasdiqlash kodi|код подтверждения|kodni kiriting", re.I), 2, "page asks for an SMS / LOGIN CODE"),
}
TG_PHISH = re.compile(r"(telegram|телеграм).{0,200}(log ?in|sign ?in|войти|kirish|vote|голос|ovoz)", re.I | re.S)
JS_REDIRECT = re.compile(r"(window\.location|location\.href|location\.replace|http-equiv=[\"']refresh)", re.I)
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _is_private(host: str) -> bool:
    """Do not let a link make the VM scan its own network (SSRF)."""
    try:
        for fam, _, _, _, addr in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(addr[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
    except socket.gaierror:
        return False
    return False


def inspect_url(url: str, timeout: float = 10.0) -> dict:
    out = {"url": url, "chain": [], "findings": [], "score": 0}

    def add(s, t):
        out["score"] += s
        out["findings"].append({"score": s, "finding": t})

    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "uz,ru;q=0.8,en;q=0.6"})
    cur = url
    resp = None
    try:
        for _ in range(8):
            host = urlparse(cur).hostname or ""
            if _is_private(host):
                add(2, "link points to a private/internal address")
                break
            resp = s.get(cur, allow_redirects=False, timeout=timeout, stream=True)
            out["chain"].append({"url": cur, "status": resp.status_code})
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                cur = urljoin(cur, resp.headers.get("Location", ""))
                resp.close()
                continue
            break
    except requests.RequestException as e:
        msg = str(e)
        out["error"] = f"{type(e).__name__}: {msg[:120]}"
        if any(k in msg for k in ("NameResolutionError", "Failed to resolve", "Name or service not known",
                                  "nodename nor servname", "No address associated", "getaddrinfo failed")):
            out["dns_failed"] = True          # the domain does not exist (or OCR misread it)
            add(0, "this domain does not exist")
        else:
            add(0, "site did not respond (could be taken down already)")
        return _finish(out)
    if resp is None:
        return _finish(out)

    out["final_url"] = cur
    first, last = urlparse(url).hostname, urlparse(cur).hostname
    if len(out["chain"]) > 1 and first != last:
        add(1 if len(out["chain"]) <= 3 else 2, f"redirects {len(out['chain']) - 1}x: {first} -> {last}")
    ctype = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
    disp = resp.headers.get("Content-Disposition", "")
    out["content_type"] = ctype
    fname = (re.findall(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", disp) or [urlparse(cur).path.rsplit("/", 1)[-1] or "download"])[0]

    is_download = ctype in DOWNLOAD_TYPES or "attachment" in disp.lower() or \
        fname.lower().endswith((".apk", ".xapk", ".exe", ".msi", ".zip", ".rar", ".scr", ".jar"))
    if is_download:
        data = bytearray()
        for chunk in resp.iter_content(65536):
            data += chunk
            if len(data) > MAX_FILE:
                break
        resp.close()
        add(3, f"link immediately DOWNLOADS a file: {fname} ({len(data) // 1024} KB)")
        if len(data) <= MAX_FILE:
            fr = analyze_bytes(bytes(data), fname)
            out["downloaded_file"] = fr
            out["score"] += fr["score"]
            out["findings"] += [{"score": f["score"], "finding": "downloaded file: " + f["finding"]} for f in fr["findings"][:8]]
        return _finish(out)

    html = b""
    for chunk in resp.iter_content(65536):
        html += chunk
        if len(html) > MAX_HTML:
            break
    resp.close()
    text = html.decode(resp.encoding or "utf-8", errors="replace")
    t = TITLE.search(text)
    out["title"] = re.sub(r"\s+", " ", t.group(1)).strip()[:120] if t else ""
    fields = " ".join(FORM_FIELD_RE.findall(text))
    asked = set()
    for key, (rx, sc, why) in FIELD_PATTERNS.items():
        if rx.search(fields):
            asked.add(key)
            add(sc, why)
    # a fake Telegram login must actually ASK for phone / code / password — news sites mention "Telegram" + "kirish" too
    if TG_PHISH.search(text) and asked & {"phone", "code", "password"} \
            and "telegram.org" not in (last or "") and not (last or "").endswith("t.me"):
        add(3, "imitates a Telegram login / voting page on a non-Telegram site (account takeover scam)")
    if JS_REDIRECT.search(text):
        add(1, "page redirects with JavaScript / meta-refresh")
    apk_links = re.findall(r"href=[\"']([^\"']+\.(?:apk|exe|xapk))[\"']", text, re.I)
    if apk_links:
        add(3, f"page offers app downloads: {', '.join(sorted(set(apk_links))[:3])}")
    if resp.status_code >= 400:
        add(0, f"HTTP {resp.status_code}")
    return _finish(out)


def _finish(out):
    out["verdict"] = "DANGEROUS" if out["score"] >= 6 else "SUSPICIOUS" if out["score"] >= 3 else "LOW_RISK"
    out["findings"].sort(key=lambda f: -f["score"])
    return out


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(inspect_url(sys.argv[1]), indent=1, default=str))


# ---------------------------------------------------------------------------
# Telegram channels / posts (public preview pages t.me/s/<channel>, t.me/<channel>/<id>?embed=1)
# ---------------------------------------------------------------------------
from html.parser import HTMLParser  # noqa: E402
from urllib.parse import parse_qs  # noqa: E402

TG_HOSTS = {"t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog"}
_RESERVED = {"s", "joinchat", "addstickers", "addemoji", "share", "proxy", "socks", "setlanguage", "login",
             "addlist", "boost", "giftcode", "invoice", "contact", "addtheme", "iv", "bg", "c"}


def telegram_target(url: str) -> dict | None:
    """Classify a t.me link: channel / post / bot / invite / other. None if it is not a Telegram link."""
    u = url if re.match(r"^[a-z]+://", url, re.I) else "https://" + url
    p = urlparse(u)
    if (p.hostname or "").lower() not in TG_HOSTS:
        return None
    parts = [x for x in p.path.split("/") if x]
    if not parts:
        return {"kind": "other"}
    if parts[0].startswith("+") or parts[0] == "joinchat":
        return {"kind": "invite"}
    if parts[0] == "s" and len(parts) >= 2:
        parts = parts[1:]
    if parts[0].lower() in _RESERVED:
        return {"kind": "other", "name": parts[0]}
    name = parts[0]
    if name.lower().endswith("bot"):
        return {"kind": "bot", "name": name}
    if len(parts) >= 2 and parts[1].isdigit():
        return {"kind": "post", "name": name, "post": int(parts[1])}
    return {"kind": "channel", "name": name}


class _TgParser(HTMLParser):
    """Collects channel header + every post's text and links from a Telegram preview page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.posts, self.cur, self.depth, self.text_depth = [], None, 0, None
        self.title, self.verified, self.description, self.counters = "", False, "", {}
        self._grab, self._counter_val = None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class", "") or ""
        if tag == "div":
            self.depth += 1
        if "tgme_widget_message " in cls + " " and a.get("data-post"):
            self.cur = {"id": a["data-post"], "text": "", "links": []}
            self.posts.append(self.cur)
        if tag == "div" and "tgme_widget_message_text" in cls and self.cur is not None:
            self.text_depth = self.depth
        if tag == "a" and self.cur is not None and a.get("href"):
            href = a["href"]
            if href.startswith(("http://", "https://")) and href not in self.cur["links"]:
                if self.text_depth is not None or "tgme_widget_message_link_preview" in cls:
                    self.cur["links"].append(href)
        if tag == "br" and self.text_depth is not None and self.cur is not None:
            self.cur["text"] += "\n"
        if "verified-icon" in cls:
            self.verified = True
        if "tgme_channel_info_header_title" in cls or "tgme_page_title" in cls or \
                ("tgme_widget_message_owner_name" in cls and not self.title):
            self._grab = "title"
        elif "tgme_channel_info_description" in cls or "tgme_page_description" in cls:
            self._grab = "description"
        elif "counter_value" in cls:
            self._grab = "counter_value"
        elif "counter_type" in cls:
            self._grab = "counter_type"

    def handle_endtag(self, tag):
        if tag == "div":
            if self.text_depth is not None and self.depth == self.text_depth:
                self.text_depth = None
            if self._grab in ("title", "description"):
                self._grab = None
            self.depth -= 1
        if tag == "span" and self._grab in ("counter_value", "counter_type"):
            self._grab = None
        if tag == "a" and self._grab == "title" and self.title:
            self._grab = None

    def handle_data(self, data):
        if self.text_depth is not None and self.cur is not None:
            self.cur["text"] += data
        if self._grab == "title" and not self.title:
            self.title = data.strip()
        elif self._grab == "description":
            self.description += data
        elif self._grab == "counter_value":
            self._counter_val = data.strip()
        elif self._grab == "counter_type" and self._counter_val:
            self.counters[data.strip()] = self._counter_val
            self._counter_val = None


def inspect_telegram(url: str, max_posts: int = 10, timeout: float = 12.0) -> dict:
    t = telegram_target(url)
    out = {"url": url, "telegram": t or {}, "kind": (t or {}).get("kind", "other")}
    if not t or t["kind"] in ("invite", "other", "bot"):
        return out
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "en"})
    page = (f"https://t.me/{t['name']}/{t['post']}?embed=1&mode=tme" if t["kind"] == "post"
            else f"https://t.me/s/{t['name']}")
    try:
        r = s.get(page, timeout=timeout)
    except requests.RequestException as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:100]}"
        return out
    if t["kind"] == "channel" and "/s/" not in r.url:
        out["kind"] = "user_or_group"       # t.me/s/<name> redirects when it is a person / group / private channel
    p = _TgParser()
    p.feed(r.text[:3_000_000])
    posts = [{"id": x["id"], "text": re.sub(r"[ \t]+", " ", x["text"]).strip()[:1500], "links": x["links"][:10]}
             for x in p.posts]
    if t["kind"] == "channel":
        posts = posts[-max_posts:]
    if out["kind"] == "user_or_group":
        page_info = _TgParser()
        try:
            page_info.feed(s.get(f"https://t.me/{t['name']}", timeout=timeout).text[:1_000_000])
            p.title, p.description, p.verified = page_info.title, page_info.description, page_info.verified
        except requests.RequestException:
            pass
    out.update({"title": p.title, "verified": p.verified, "description": p.description.strip()[:400],
                "subscribers": p.counters.get("subscribers") or p.counters.get("members"), "posts": posts})
    return out
