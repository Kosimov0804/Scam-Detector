"""
Loads the SAVED models (never retrains) and turns one Telegram message into a
verdict that the bot can show:  SAFE / SUSPICIOUS / DANGEROUS + reasons.

    from src.predictor import Predictor
    p = Predictor()
    p.analyze_text("Congratulations! claim your bonus at http://bonus-uz.xyz/app.apk")
"""
import pathlib

import numpy as np
import scipy.sparse as sp

from .features import HashingTfidf, handcrafted
from .models import load_model
from .textclean import clean_text, extract_bot_mentions, extract_risky_files, extract_urls
from .url_features import char_ngrams, explain, lexical_matrix

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"

SAFE, SUSPICIOUS, DANGEROUS = "SAFE", "SUSPICIOUS", "DANGEROUS"
ORDER = {SAFE: 0, SUSPICIOUS: 1, DANGEROUS: 2}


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

    # ------------------------------------------------------------------
    def analyze_text(self, raw: str) -> dict:
        raw = raw or ""
        words = len(clean_text(raw).split())
        p_text = self.text_prob(raw) if words >= 2 else 0.0
        urls = extract_urls(raw)
        url_res = [{"url": u, "prob": p, "flags": explain(u), "malicious": p >= self.url_thr}
                   for u, p in zip(urls, self.url_probs(urls))]
        bots = extract_bot_mentions(raw) + [u["url"].rsplit("/", 1)[-1].split("?")[0].lower()
                                             for u in url_res if "opens a Telegram BOT" in " ".join(u["flags"])]
        files = extract_risky_files(raw)

        reasons, verdict = [], SAFE

        def raise_to(v):
            nonlocal verdict
            if ORDER[v] > ORDER[verdict]:
                verdict = v

        if p_text >= self.text_thr:
            raise_to(SUSPICIOUS)
            reasons.append(f"text looks like spam/scam ({p_text:.0%} by our AI model)")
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

        return {"verdict": verdict, "spam_prob": p_text, "text_threshold": self.text_thr, "urls": url_res,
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
