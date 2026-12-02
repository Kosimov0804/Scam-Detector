"""
Step 1 — DATA COLLECTION
========================
Downloads every public data source we use into data/raw/ and writes a
manifest (data/raw/MANIFEST.json) with the URL, date and SHA-256 of each
file, so the report can state exactly where the data came from.

Sources (all reused, all disclosed in README "Reuse disclosure"):
  * telegram_spam_ham.csv   – Telegram group messages labelled spam/ham
                              (huggingface.co/datasets/thehamkercat/telegram-spam-ham, WTFPL)
  * telegram_ru_spam.parquet – RUSSIAN Telegram chat messages labelled spam/ham
                              (huggingface.co/datasets/alt-gnome/telegram-spam, CC0)
  * uzbek_reviews.parquet   – UZBEK app reviews, used only as examples of NORMAL
                              Uzbek text (no public Uzbek spam dataset exists)
                              (huggingface.co/datasets/risqaliyevds/uzbek-sentiment-analysis, MIT)
  * uz_telegram_blogs.parquet – posts from 128 curated Uzbek Telegram channels (UzCrawl, Apache-2.0) -> ham
  * uz_support_dialogs.parquet – Uzbek customer-support dialogs about cards, banks, delivery (Apache-2.0)
                              -> ham "hard negatives": legitimate talk on the same topics scammers use
  * sms_spam.zip            – UCI SMS Spam Collection (CC BY 4.0)
  * phishing_url_*.parquet  – Hannousse & Yahiouche 2021 phishing URL dataset
                              (huggingface.co/datasets/pirocheto/phishing-url)
  * openphish_feed.txt      – LIVE phishing URLs collected today (openphish.com community feed)
  * urlhaus_recent.json     – (optional, needs free Auth-Key) LIVE malware-distribution URLs (incl. .apk/.exe) collected today
                              (urlhaus.abuse.ch, CC0)
  * tranco_top1m.zip        – popular (benign) domains, Tranco list

The two live feeds are what *we* collect: run this script on different days
and the snapshots accumulate under data/raw/snapshots/<date>/ — that is a
team-collected dataset of fresh threats that no public dataset contains.

SAFETY: malicious URLs are only stored as TEXT. Nothing is ever opened.

Usage:  python scripts/collect_data.py
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"

SOURCES = {
    "telegram_spam_ham.csv": "https://huggingface.co/datasets/thehamkercat/telegram-spam-ham/resolve/main/dataset.csv",
    "telegram_ru_spam.parquet": "https://huggingface.co/datasets/alt-gnome/telegram-spam/resolve/main/data/train-00000-of-00001.parquet",
    "uzbek_reviews.parquet": "https://huggingface.co/datasets/risqaliyevds/uzbek-sentiment-analysis/resolve/main/data/train-00000-of-00001.parquet",
    # normal Uzbek text (ham) so the model learns what SAFE Uzbek Telegram messages look like
    "uz_telegram_blogs.parquet": "https://huggingface.co/datasets/tahrirchi/uz-crawl/resolve/main/data/telegram_blogs-00000-of-00001.parquet",
    "uz_support_dialogs.parquet": "https://huggingface.co/datasets/AsrorAsr/uzbek-customer-support-dialogs/resolve/main/data/train-00000-of-00001.parquet",
    "sms_spam.zip": "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
    "phishing_url_train.parquet": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/train.parquet",
    "phishing_url_test.parquet": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/test.parquet",
    "openphish_feed.txt": "https://openphish.com/feed.txt",
    "tranco_top1m.zip": "https://tranco-list.eu/top-1m.csv.zip",
}
LIVE_FEEDS = {"openphish_feed.txt", "urlhaus_recent.json"}
# URLhaus (malware URLs, many .apk/.exe) needs a FREE Auth-Key since Oct 2026:
#   get one at https://auth.abuse.ch/  then  export URLHAUS_AUTH_KEY=...
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
UA = "telegram-spam-detector-student-project/1.0"


def download(url: str, dest: pathlib.Path, headers: dict | None = None) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(force: bool = False) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    snap = RAW / "snapshots" / today
    manifest_path = RAW / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    for name, url in SOURCES.items():
        dest = RAW / name
        live = name in LIVE_FEEDS
        if dest.exists() and not force and not live:
            print(f"[skip] {name} (already downloaded)")
            continue
        print(f"[get ] {name}  <-  {url}")
        try:
            download(url, dest)
        except Exception as e:  # keep going: one dead source must not kill the pipeline
            print(f"[FAIL] {name}: {e}", file=sys.stderr)
            continue
        if live:  # keep a dated copy so live collections accumulate over days
            snap.mkdir(parents=True, exist_ok=True)
            shutil.copy(dest, snap / name)
        manifest[name] = {"url": url, "downloaded": today, "bytes": dest.stat().st_size, "sha256": sha256(dest)}
        print(f"       {dest.stat().st_size/1e6:.2f} MB")

    key = os.environ.get("URLHAUS_AUTH_KEY")
    if key:
        dest = RAW / "urlhaus_recent.json"
        print(f"[get ] urlhaus_recent.json  <-  {URLHAUS_API}")
        try:
            download(URLHAUS_API, dest, {"Auth-Key": key})
            snap.mkdir(parents=True, exist_ok=True)
            shutil.copy(dest, snap / dest.name)
            manifest[dest.name] = {"url": URLHAUS_API, "downloaded": today, "bytes": dest.stat().st_size, "sha256": sha256(dest)}
        except Exception as e:
            print(f"[FAIL] urlhaus: {e}", file=sys.stderr)
    else:
        print("[info] URLHAUS_AUTH_KEY not set -> skipping URLhaus malware-URL feed (optional)")

    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"\nManifest written to {manifest_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main(force="--force" in sys.argv)
