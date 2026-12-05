"""
Loads the SAVED models (never retrains) and turns one Telegram message into a
verdict that the bot can show:  SAFE / SUSPICIOUS / DANGEROUS + reasons.

    from src.predictor import Predictor
    p = Predictor()
    p.analyze_text("Congratulations! claim your bonus at http://bonus-uz.xyz/app.apk")
"""
import gzip
import pathlib
from urllib.parse import urlparse

import numpy as np
import scipy.sparse as sp

from .features import HashingTfidf, handcrafted
from .models import load_model
from .textclean import clean_text, extract_bot_mentions, extract_risky_files, extract_urls
from .url_features import FREE_HOSTING, SHORTENERS, char_ngrams, explain, lexical_matrix, parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"

SAFE, SUSPICIOUS, DANGEROUS = "SAFE", "SUSPICIOUS", "DANGEROUS"
import re as _re
ASK_RE = _re.compile(r"(?i)(telefon raqam|raqamingiz|phone number|your number|номер телефона|\bkod\w*|\bcode\b|\botp\b|parol|password|пароль|"
                     r"\bкод\w*|kartangiz|karta raqam|card number|cvv|номер карты|pasport|passport|паспорт|"
                     r"botga kir|bot(?:ga)? (?:yoz|o'?t)|ro['ʻ’]?yxatdan o['ʻ’]?t|register now|перейдите|lichka)")
CODE_ASK_RE = _re.compile(
    # Uzbek: "kodni ayting / yuboring", "kelgan kodni yozing", "parolingizni bering"
    r"(?i)(?:\bkod(?:ni|ingizni|larni)\b|sms[- ]?kod\w*|parol\w*ni|cvv\w*)[^.!?\n]{0,40}?\b(?:ayt|yubor|yoz|kirit|ber|jo['ʻ’]?nat)\w*"
    # English: "tell me the code", "send us your OTP", "give me the 6-digit code"
    r"|(?i:\b(?:tell|send|give|share|read|forward)\s+(?:me|us|it to me)\s+(?:the\s+|your\s+)?(?:\d[- ]?digit\s+)?"
    r"(?:sms\s+|verification\s+|security\s+|login\s+)?(?:code|otp|password|pin|cvv))"
    # Russian: "скажите код", "продиктуйте код из смс", "назовите пароль"
    r"|(?i:\b(?:скажите|скажи|сообщите|назовите|продиктуйте|отправьте|пришлите|перешлите)\s+(?:\w+\s+){0,2}?(?:код|пароль|cvv))"
    r"|(?i:\b(?:код|пароль)\s+из\s+смс)")
IMPERSONATE_RE = _re.compile(r"(?i)(bank\w*\s+xodim|xodimi\w*|bank employee|security (?:team|service)|"
                             r"служб\w* безопасности|сотрудник\w* банка|markaziy bank|central bank|police|politsiya|полици)")

# Reputation layer (after research: precision first, popularity as a signal, never trust whole
# shared-hosting platforms — phishing lives on their sub-paths/sub-domains)
FORM_SERVICES = {"forms.gle": "Google Form", "docs.google.com": "Google Docs/Forms", "forms.office.com": "Microsoft Form",
                 "forms.yandex.ru": "Yandex Form", "typeform.com": "Typeform"}
TWO_LEVEL = {"co.uk", "com.au", "co.jp", "com.tr", "com.br", "co.in", "com.uz", "org.uz", "gov.uz", "edu.uz", "co.kr"}


# Official government websites: trusted, not opened. EXACT domain match (host == d or host ends with "." + d),
# so look-alikes like my-gov.uz, gov-kompensatsiya.top or soliq.uz.secure-login.xyz are NOT trusted.
GOV_SUFFIXES = (".gov.uz", ".gov", ".mil", ".gov.uk", ".gov.kz", ".gov.ru", ".gov.tr", ".gov.kg", ".gov.tj",
                ".gouv.fr", ".gc.ca", ".gov.au", ".europa.eu", ".bund.de")
GOV_DOMAINS = {  # Uzbek state bodies and services that do not use .gov.uz
    "gov.uz", "president.uz", "lex.uz", "soliq.uz", "cbu.uz", "senat.uz", "stat.uz", "customs.uz", "iiv.uz",
    "mudofaa.uz", "mehnat.uz", "mf.uz", "minfin.uz", "uzedu.uz", "edu.uz", "uzbmb.uz", "adliya.uz", "sud.uz",
    "prokuratura.uz", "mfa.uz", "egov.uz", "uzinfocom.uz", "uzpost.uz", "uzbekistan.travel", "kadastr.uz",
    "pm.gov.uz", "parliament.gov.uz", "imv.uz", "ombudsman.uz", "gov.ru", "gov.kz", "europa.eu", "un.org"}


def government_site(url: str) -> str | None:
    """Label of an official government website, else None."""
    host = (urlparse(url if "://" in url else "https://" + url).hostname or "").lower().rstrip(".")
    if not host:
        return None
    if any(host == d or host.endswith("." + d) for d in GOV_DOMAINS):
        return host
    if any(host.endswith(sfx) for sfx in GOV_SUFFIXES):
        return host
    return None


TG_HOSTS = {"t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog"}


def telegram_link(url: str) -> dict | None:
    """t.me link kind: channel / post / bot / invite / other; None for non-Telegram links."""
    p = urlparse(url if "://" in url else "https://" + url)
    if (p.hostname or "").lower() not in TG_HOSTS:
        return None
    parts = [x for x in p.path.split("/") if x]
    if parts and parts[0] == "s":
        parts = parts[1:]
    if not parts:
        return {"kind": "other"}
    if parts[0].startswith("+") or parts[0] == "joinchat":
        return {"kind": "invite"}
    if parts[0].lower() in {"addstickers", "addemoji", "share", "proxy", "socks", "setlanguage", "login", "addlist",
                            "boost", "giftcode", "invoice", "contact", "addtheme", "iv", "bg", "c"}:
        return {"kind": "other", "name": parts[0]}
    if parts[0].lower().endswith("bot"):
        return {"kind": "bot", "name": parts[0]}
    if len(parts) >= 2 and parts[1].isdigit():
        return {"kind": "post", "name": parts[0], "post": int(parts[1])}
    return {"kind": "channel", "name": parts[0]}


def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
ORDER = {SAFE: 0, SUSPICIOUS: 1, DANGEROUS: 2}


def _release_memory():
    """Give memory freed after loading the models back to the OS (matters on 512 MB free servers)."""
    import gc
    gc.collect()
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except (OSError, AttributeError):
        pass


class Predictor:
    def __init__(self, models_dir=MODELS):
        models_dir = pathlib.Path(models_dir)
        self.text_model, self.text_meta, _ = load_model(models_dir / "text_model.npz")
        v = np.load(models_dir / "text_vectorizer.npz")
        self.vec = HashingTfidf(**{k: (tuple(x) if isinstance(x, list) else x) for k, x in self.text_meta["vectorizer"].items()})
        self.vec.idf = v["idf"]
        self.h_mu, self.h_sd = v["std_mu"], v["std_sd"]
        self.text_thr = float(self.text_meta["threshold"])
        self.h_w = float(self.text_meta.get("handcrafted_weight", 0.3))

        self.url_model, self.url_meta, _ = load_model(models_dir / "url_model.npz")
        s = np.load(models_dir / "url_scaler.npz")
        self.u_mu, self.u_sd = s["mu"], s["sd"]
        self.url_thr = float(self.url_meta["threshold"])
        _release_memory()
        rep_file = models_dir / "popular_domains.txt.gz"
        self.popular = {}
        if rep_file.exists():
            with gzip.open(rep_file, "rt") as f:
                for i, line in enumerate(f):
                    parts = line.strip().split("\t")
                    if parts[0]:
                        self.popular[parts[0]] = int(parts[1]) if len(parts) > 1 else i + 1
        self.u_w = float(self.url_meta.get("lexical_weight", 0.3))

    # ------------------------------------------------------------------
    def text_prob(self, raw: str) -> float:
        t = clean_text(raw)
        X = self.vec.transform([t])
        H = (handcrafted([t]) - self.h_mu) / self.h_sd * self.h_w
        X = sp.hstack([X, sp.csr_matrix(H.astype(np.float32))], format="csr", dtype=np.float32)
        return float(self.text_model.predict_proba(X)[0])

    def url_probs(self, urls: list[str]) -> list[float]:
        if not urls:
            return []
        L = (lexical_matrix(urls) - self.u_mu) / self.u_sd * self.u_w
        X = sp.hstack([char_ngrams(urls), sp.csr_matrix(L.astype(np.float32))], format="csr", dtype=np.float32)
        return [float(p) for p in self.url_model.predict_proba(X)]

    def url_reputation(self, url: str, prob: float):
        """Returns (adjusted probability, note or None)."""
        _, p, host = parse(url)
        reg = registered_domain(host)
        gov = government_site(url)
        if gov:
            return 0.0, f"official government website ({gov})"
        flags = explain(url)
        risky = any("executable" in f or "IP address" in f or "'@'" in f for f in flags)
        if risky:
            return prob, None
        for dom, label in FORM_SERVICES.items():
            if host == dom or host.endswith("." + dom):
                return min(prob, 0.35), f"{label} link — fine for surveys, but never type passwords, card numbers or SMS codes into it"
        if any(h in host for h in FREE_HOSTING) or reg in SHORTENERS or host in SHORTENERS:
            return prob, None             # anyone can publish there: keep the model's judgement
        rank = self.popular.get(reg) or self.popular.get(host)
        if rank:
            return min(prob, 0.25), f"popular site (top {rank:,} worldwide)"
        return prob, None

    # ------------------------------------------------------------------
    def analyze_text(self, raw: str) -> dict:
        raw = raw or ""
        words = len(clean_text(raw).split())
        p_text = self.text_prob(raw) if words >= 2 else 0.0
        urls = extract_urls(raw)
        url_res = []
        for u, p in zip(urls, self.url_probs(urls)):
            p_adj, note = self.url_reputation(u, p)
            url_res.append({"url": u, "prob": p_adj, "model_prob": p, "note": note, "flags": explain(u),
                            "malicious": p_adj >= self.url_thr})
        bots = extract_bot_mentions(raw) + [parse(u["url"])[1].path.strip("/").split("/")[0].lower()
                                             for u in url_res if "opens a Telegram BOT" in " ".join(u["flags"])]
        bots = [b for b in bots if b]
        files = extract_risky_files(raw)

        reasons, verdict = [], SAFE
        link_only = False

        def raise_to(v):
            nonlocal verdict
            if ORDER[v] > ORDER[verdict]:
                verdict = v

        if p_text >= self.text_thr:
            raise_to(SUSPICIOUS)
            reasons.append(f"text looks like spam/scam ({p_text:.0%} by our AI model)")
        code_ask = CODE_ASK_RE.search(raw)
        if code_ask:
            # rule, independent of the model: legitimate banks/services NEVER ask you to tell an SMS code,
            # password or CVV (Central Bank of Uzbekistan / bank warnings)
            raise_to(DANGEROUS if IMPERSONATE_RE.search(raw) or p_text >= 0.6 else SUSPICIOUS)
            reasons.append("asks you to tell/send a code, password or CVV — no real bank or service ever asks for this")
        if p_text >= self.text_thr:
            pass
        elif p_text >= 0.6 and (urls or bots or files or ASK_RE.search(raw)):
            # two-stage idea: the model alone must be very sure (<=1 % false alarms); a medium score
            # counts only together with an independent signal (asks for data, link, bot, file)
            raise_to(SUSPICIOUS)
            what = "asks for personal data / codes" if ASK_RE.search(raw) else "contains a link, bot or file"
            reasons.append(f"text looks somewhat like spam ({p_text:.0%}) and {what}")
            link_only = not ASK_RE.search(raw) and not files and not bots
        for u in url_res:
            if u["prob"] >= max(0.85, self.url_thr):
                raise_to(DANGEROUS)
                reasons.append(f"link {u['url'][:60]} is very likely phishing/malware ({u['prob']:.0%})")
            elif u["malicious"]:
                raise_to(SUSPICIOUS)
                reasons.append(f"link {u['url'][:60]} looks suspicious ({u['prob']:.0%})")
            if any("executable" in f for f in u["flags"]):
                raise_to(DANGEROUS)
                reasons.append("link downloads an app/executable directly")
        if files:
            raise_to(DANGEROUS if p_text >= self.text_thr * 0.6 or urls else SUSPICIOUS)
            reasons.append("mentions installable files: " + ", ".join(files[:3]) + " — never install apps from chats")
        if bots and (p_text >= self.text_thr * 0.6 or verdict != SAFE):
            raise_to(SUSPICIOUS)
            reasons.append("asks you to open a bot (" + ", ".join("@" + b for b in sorted(set(bots))[:3]) +
                           ") — scam bots steal phone numbers, login codes and card data")
        if p_text >= 0.97 and (urls or bots):
            raise_to(DANGEROUS)

        hard_signal = bool(CODE_ASK_RE.search(raw) or ASK_RE.search(raw) or files or bots)
        return {"verdict": verdict, "link_only_suspicion": link_only and len(reasons) == 1,
                "asks_data": bool(ASK_RE.search(raw)),
                "hard_signal": hard_signal, "spam_prob": p_text, "text_threshold": self.text_thr, "urls": url_res,
                "bots": sorted(set(bots)), "risky_files": files, "reasons": reasons}


if __name__ == "__main__":
    import json
    import sys
    p = Predictor()
    for msg in sys.argv[1:] or [
        "Hey, are we still meeting at 6 near the library?",
        "🎁 Congratulations! You won 5 000 000 so'm. Install the app to claim: http://payme-bonus.xyz/Payme_Bonus.apk",
        "Telegram Premium FREE for 3 months!! verify your account here t.me/PremiumGiftRobot?start=ref123",
        "Check the lecture slides: https://github.com/iut-ai/course/blob/main/week5.pdf",
    ]:
        r = p.analyze_text(msg)
        print(f"\n{msg}\n -> {r['verdict']}  spam={r['spam_prob']:.2f}  " + json.dumps(r["reasons"], ensure_ascii=False))
