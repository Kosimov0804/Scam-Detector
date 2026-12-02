"""
URL features written from scratch.

Two views of a URL:
  1. lexical hand-crafted features (length, dots, digits, IP host, suspicious
     TLD, brand words in the path, .apk/.exe download, shortener, entropy ...)
  2. hashed character 3-5 grams of the URL (lets the model learn patterns
     like "secure-login", "-verify", "paypa1" by itself)

Only the URL STRING is used — the model never visits the link. Visiting is
done (optionally) inside the sandbox VM, see sandbox/.
"""
import math
import re
import zlib
from urllib.parse import urlparse

import numpy as np
import scipy.sparse as sp

SUSPICIOUS_TLDS = {"xyz", "top", "club", "online", "site", "icu", "buzz", "monster", "rest", "click", "link", "live",
                   "shop", "store", "info", "tk", "ml", "ga", "cf", "gq", "work", "fit", "cam", "zip", "mov", "pw",
                   "cc", "su", "best", "sbs", "cfd", "lol", "quest", "app", "dev", "pages"}
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
              "tiny.cc", "clck.ru", "bitly.com", "s.id", "v.gd"}
FREE_HOSTING = ("pages.dev", "workers.dev", "web.app", "firebaseapp.com", "github.io", "gitbook.io", "vercel.app",
                "netlify.app", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me", "blogspot.com",
                "sites.google.com", "ngrok", "duckdns.org", "r2.dev", "repl.co")
KEYWORDS = ("login", "signin", "verify", "verification", "account", "update", "secure", "security", "bank",
            "wallet", "confirm", "password", "webscr", "billing", "support", "auth", "telegram", "premium",
            "gift", "bonus", "free", "airdrop", "claim", "reward", "click", "payment", "recover", "unlock")
BRANDS = ("paypal", "apple", "microsoft", "office", "outlook", "google", "facebook", "instagram", "whatsapp",
          "telegram", "netflix", "amazon", "binance", "metamask", "trustwallet", "steam", "click", "payme",
          "uzcard", "humo", "kapitalbank", "sberbank", "tinkoff", "visa", "mastercard")
RISKY_EXT = (".apk", ".xapk", ".exe", ".msi", ".scr", ".bat", ".js", ".jar", ".vbs", ".ps1", ".zip", ".rar", ".dmg", ".iso", ".lnk")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

URL_FEATURE_NAMES = ["len_log", "host_len", "path_len_log", "n_dots_host", "n_hyphens_host", "n_subdomains",
                     "n_digits_ratio", "is_ip", "has_at", "has_port", "is_https", "suspicious_tld", "shortener",
                     "free_hosting", "n_keywords", "brand_in_sub_or_path", "risky_extension", "n_params",
                     "host_entropy", "path_depth", "double_slash_in_path", "punycode", "is_telegram",
                     "telegram_bot_link", "tld_len"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(v / len(s) * math.log2(v / len(s)) for v in counts.values())


def parse(url: str):
    u = url if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I) else "http://" + url
    p = urlparse(u)
    host = (p.hostname or "").lower()
    return u, p, host


def lexical(url: str) -> list[float]:
    u, p, host = parse(url)
    low = u.lower()
    path = (p.path or "") + ("?" + p.query if p.query else "")
    parts = host.split(".")
    tld = parts[-1] if parts else ""
    registered = ".".join(parts[-2:]) if len(parts) >= 2 else host
    sub_and_path = ".".join(parts[:-2]) + path.lower()
    is_tg = registered in ("t.me", "telegram.me", "telegram.dog") or host in ("t.me", "telegram.me")
    tg_bot = is_tg and bool(re.match(r"^/[A-Za-z0-9_]*bot\b", p.path or "", re.I))
    return [
        math.log1p(len(u)),
        len(host),
        math.log1p(len(path)),
        host.count("."),
        host.count("-"),
        max(len(parts) - 2, 0),
        sum(c.isdigit() for c in u) / max(len(u), 1),
        float(bool(IP_RE.match(host))),
        float("@" in u.split("//", 1)[-1]),
        float(p.port is not None if not _bad_port(p) else 1.0),
        float(p.scheme == "https"),
        float(tld in SUSPICIOUS_TLDS),
        float(registered in SHORTENERS or host in SHORTENERS),
        float(any(h in host for h in FREE_HOSTING)),
        float(sum(k in low for k in KEYWORDS)),
        float(any(b in sub_and_path for b in BRANDS)),
        float(any((p.path or "").lower().endswith(e) for e in RISKY_EXT)),
        float(len(p.query.split("&")) if p.query else 0),
        _entropy(host),
        float((p.path or "").count("/")),
        float("//" in (p.path or "")),
        float("xn--" in host),
        float(is_tg),
        float(tg_bot),
        float(len(tld)),
    ]


def _bad_port(p) -> bool:
    try:
        p.port
        return False
    except ValueError:
        return True


def lexical_matrix(urls) -> np.ndarray:
    return np.array([lexical(u) for u in urls], dtype=np.float32)


def char_ngrams(urls, n_features=2**16, ngrams=(3, 5)) -> sp.csr_matrix:
    indptr, indices, data = [0], [], []
    for url in urls:
        s = url.lower()
        s = re.sub(r"^https?://(www\.)?", "", s)
        row = {}
        for n in range(ngrams[0], ngrams[1] + 1):
            for i in range(len(s) - n + 1):
                j = zlib.crc32(s[i:i + n].encode()) % n_features
                row[j] = row.get(j, 0.0) + 1.0
        indices.extend(row.keys())
        data.extend(row.values())
        indptr.append(len(indices))
    X = sp.csr_matrix((np.array(data, dtype=np.float32), np.array(indices, dtype=np.int64), np.array(indptr)),
                      shape=(len(urls), n_features))
    X.data = 1 + np.log(X.data)
    norms = np.sqrt(np.asarray(X.multiply(X).sum(1)).ravel()) + 1e-12
    return (sp.diags(1 / norms) @ X).tocsr().astype(np.float32)


def explain(url: str) -> list[str]:
    """Human-readable red flags for the bot reply."""
    f = dict(zip(URL_FEATURE_NAMES, lexical(url)))
    flags = []
    if f["is_ip"]: flags.append("uses a raw IP address instead of a domain")
    if f["has_at"]: flags.append("contains '@' (real destination hidden)")
    if f["suspicious_tld"]: flags.append("cheap/abused top-level domain")
    if f["shortener"]: flags.append("link shortener hides the real destination")
    if f["free_hosting"]: flags.append("hosted on a free site builder (common for phishing)")
    if f["brand_in_sub_or_path"]: flags.append("brand name used outside the real domain")
    if f["risky_extension"]: flags.append("direct download of an app/executable")
    if f["punycode"]: flags.append("look-alike (punycode) domain")
    if f["telegram_bot_link"]: flags.append("opens a Telegram BOT — never share phone number, codes or card data with it")
    if f["n_subdomains"] >= 3: flags.append("many sub-domains")
    if not f["is_https"]: flags.append("not HTTPS")
    return flags
