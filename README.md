# 🛡️ Telegram Spam & Scam Detector with a Sandbox VM

**IUT · Artificial Intelligence (Fall 2026) · Team project**

> Scammers on Telegram send messages with fake prizes, phishing links, **malicious `.apk` / `.exe` files** and
> **bots that steal phone numbers and login codes**. Our Telegram bot checks any forwarded message or file with
> our own AI models and opens links and files **only inside an isolated virtual machine**, then tells the user
> whether it is SAFE, SUSPICIOUS or DANGEROUS, and why.

```
 user forwards message / file
            │
            ▼
 ┌────────────────────── Telegram bot (bot/bot.py) — runs on our laptop ──────────────────────┐
 │  text ─► clean_text() ─► MESSAGE MODEL (own MLP neural net) ─► spam probability            │
 │  links ─► URL MODEL (own MLP on char n-grams + 25 lexical features) ─► phishing probability│
 │  rules: .apk/.exe mentions, @…bot / t.me/…bot links                                        │
 │  files & links ───────────────┐                                                            │
 └───────────────────────────────┼────────────────────────────────────────────────────────────┘
                                 │ HTTP, 127.0.0.1:8088 only, shared token
                                 ▼
 ┌──────────── Sandbox VM (QEMU/KVM, Ubuntu, -snapshot = reset to clean every start) ─────────┐
 │  file_analyzer.py: APK permissions, Telegram-bot-token exfiltration, PE injection APIs,    │
 │                    packing, double extensions, macros, password-protected archives…       │
 │  url_inspector.py: follows redirects, detects APK downloads, password/phone/card/OTP forms,│
 │                    fake Telegram-login pages                                               │
 │  firewall: VM can reach the internet but NOT the host or the local network                 │
 └────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Quick start (local demo)

Tested on Ubuntu 24.04+ / Python 3.12–3.14.

```bash
cd telegram-spam-detector
python3 -m venv .venv          # if this fails: sudo apt install python3-venv
.venv/bin/pip install -r requirements.txt
```

**1. Data + training** (≈10 min; or run `notebooks/telegram_spam_detector_colab.ipynb` in Google Colab and copy `models/` back)

```bash
.venv/bin/python scripts/collect_data.py
.venv/bin/python scripts/prepare_data.py
.venv/bin/python scripts/train_text.py
.venv/bin/python scripts/train_url.py
```

**2. Sandbox VM** (one-time build ≈5–10 min, needs `qemu-system-x86`, `qemu-utils`, `xorriso`, and access to `/dev/kvm`)

```bash
sudo apt install qemu-system-x86 qemu-utils xorriso    # if missing
./sandbox/vm/create_vm.sh     # once
./sandbox/vm/start_vm.sh      # before every demo   (./sandbox/vm/stop_vm.sh to stop + wipe)
```

**3. Telegram bot**: create a bot with [@BotFather](https://t.me/BotFather), then:

```bash
cp .env.example .env          # put TELEGRAM_BOT_TOKEN=... inside
.venv/bin/python bot/bot.py
```

Open your bot in Telegram, then forward it a message or send it a file. Without the VM you can set `SANDBOX_MODE=local` in `.env`
for development: files get static analysis in a subprocess on the laptop, and links are not opened.

Quick check without Telegram: `.venv/bin/python -m src.predictor "your message here"`.

## Project structure

| Path | What | Who built it |
|---|---|---|
| `scripts/collect_data.py` | downloads datasets + **live** phishing feed (dated snapshots accumulate) | team |
| `scripts/prepare_data.py` | cleaning, conflict removal, cross-source de-dup, splits → `data/processed/CLEANING_REPORT.md` | team |
| `src/textclean.py` | normalisation shared by training and the bot (fancy-unicode, leet-speak, links) | team |
| `src/features.py` | hashing TF-IDF (word 1–2 + char 3–5 grams), hand-crafted features | team (from scratch) |
| `src/url_features.py` | 25 lexical URL features + URL char n-grams + human-readable red flags | team (from scratch) |
| `src/models.py` | Naive Bayes, Logistic Regression, **MLP with hand-written backprop + lazy sparse Adam** | team (from scratch) |
| `src/metrics.py` | accuracy / precision / recall / F1 / ROC-AUC / threshold tuning | team (from scratch) |
| `scripts/train_text.py`, `train_url.py` | experiments, model selection, saved models, plots → `results/` | team |
| `src/predictor.py` | loads saved models, combines model scores + rules into a verdict | team |
| `bot/bot.py` | Telegram bot (UI), `/report` collects new labelled data | team |
| `src/chat_screenshot.py` | rebuilds a conversation from a **chat screenshot** (who wrote what via position / bubble colour) + chat scam patterns (wrong-number opener, fake identity, pivot to investment…) | team |
| `sandbox/analyzer/image_ocr.py` | screenshot OCR inside the VM (RapidOCR engine) + bubble-colour sampling | team (OCR engine reused) |
| `sandbox/analyzer/` | static file analyzer, URL inspector, HTTP API (runs in VM) | team |
| `sandbox/vm/` | QEMU VM build/start/stop scripts, cloud-init, firewall | team |
| `notebooks/…colab.ipynb` | whole training pipeline for Google Colab | team |

## Experiments

Full tables: `results/text_experiments.md` and `results/url_experiments.md` (regenerated on every training run).

**Key results (run of 2026-12-02, test set = 9,559 messages, templates never seen in training)**

| | Selected model | Test F1 | Other |
|---|---|---|---|
| Messages (63,721 msgs: EN + RU + UZ) | own MLP, 2 hidden layers (128, 32), dropout 0.5 | **0.979** | AUC 0.998, false alarms 1.7%; sklearn reference 0.975 |
| Links (12,029 URLs) | own MLP + live URLs we collected | **0.938** | on fresh live phishing: F1 **0.95** (0.84 without our live data) |

Data experiments (same test set): SMS data only gives F1 0.72, English data only 0.80, and everything except the
smishing + Uzbek files 0.91, so each data addition clearly helps. Held-out Uzbek scam templates: 164/164 caught.
Adding the Russian and Uzbek data also fixed a real bug: before, any Russian text was flagged as spam.
- **Message model:** majority baseline, keyword rules, Naive Bayes (2 feature sets), Logistic Regression
  (4 variants), MLP (3 architectures), a **data-version** experiment (SMS-only data, and English-only data, vs. the full multilingual data), and sklearn
  as a reference check of our implementation.
- **URL model:** majority baseline, red-flag rules, Naive Bayes, Logistic Regression (3 feature sets), MLP (2 architectures),
  and a **data-version** experiment that adds the phishing URLs we collected live and evaluates on held-out live URLs.

## Collecting our own data

- `data/collected/*.csv` (`text,label,source,collected_by,date`): put real spam/scam messages here that team members
  received (Uzbek / Russian / English). See `telegram_collected_TEMPLATE.csv`. `prepare_data.py` picks them up automatically.
- Users of the bot reply to a message with `/report spam` or `/report ham`, which appends it to `data/collected/bot_reports.csv`.
- Every run of `collect_data.py` stores a dated snapshot of the live phishing feed in `data/raw/snapshots/`.

## Reuse disclosure

| Reused | Used for | Licence |
|---|---|---|
| [thehamkercat/telegram-spam-ham](https://huggingface.co/datasets/thehamkercat/telegram-spam-ham) | message training data | WTFPL |
| [alt-gnome/telegram-spam](https://huggingface.co/datasets/alt-gnome/telegram-spam) | **Russian** Telegram chat messages (spam/ham) | CC0 |
| [risqaliyevds/uzbek-sentiment-analysis](https://huggingface.co/datasets/risqaliyevds/uzbek-sentiment-analysis) | 4,000 **Uzbek** app reviews, used only as normal (ham) Uzbek text | MIT |
| IMC25 Smishing Dataset (Agarwal et al. 2025) + spam-and-marketing-sms (S. Chua), via `data/external/real_spam.csv` | 15,364 real English smishing SMS (bank, delivery, government…) — spam only | research dataset, licence to be confirmed; file not in this repo |
| `data/external/uz_spam_synthetic.csv` (found online by the team) | 1,500 **synthetic** Uzbek Telegram scam messages from 36 templates — spam only | origin/licence to be confirmed; file not in this repo |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | message training data | CC BY 4.0 |
| [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) (Hannousse & Yahiouche 2021) | URL training data | see dataset card |
| [OpenPhish community feed](https://openphish.com/), optional [URLhaus](https://urlhaus.abuse.ch/) | live malicious URLs | free community feeds |
| [Tranco list](https://tranco-list.eu/) | benign domains | free |
| numpy / scipy / pandas | arrays, sparse matrices (no ML algorithms) | BSD |
| scikit-learn | **only** reference row #13 to sanity-check our own logistic regression | BSD |
| python-telegram-bot, requests | bot framework, HTTP | LGPL / Apache |
| androguard, pefile | parsing APK / Windows EXE files inside the VM | Apache / MIT |
| RapidOCR (PaddleOCR PP-OCR models) + onnxruntime, Pillow | reading text from chat screenshots inside the VM | Apache 2.0 / MIT / HPND |
| Ubuntu cloud image, QEMU | the sandbox virtual machine | various open-source |

## Limitations and future work

- Uzbek spam in training is **synthetic** (36 templates) and Uzbek ham is app reviews, so the model may partly learn
  "template style" rather than "scam". The split keeps whole templates out of training so the test score is honest, but
  collecting **real** Uzbek scam messages (`data/collected/`, `/report`) is still the most valuable next step.
  Experiments #14 and #15 measure what the multilingual and the external data each add.
- The sandbox does **static** analysis only: files are never executed. Real dynamic analysis would need an Android emulator
  for APKs and a Windows VM for EXEs, e.g. CAPE Sandbox.
- The smishing data is 100% spam, and we have few **legitimate** bank / delivery notifications, so real notices like
  "your order was delivered" can be flagged. Collecting such normal notifications as ham is a concrete next step.
- The benign "live" URLs are Tranco homepages with generated paths, so the live false-alarm rate is optimistic.
- Screenshot analysis relies on hand-written chat patterns for "wrong number" / pig-butchering scams; our text model
  scores such Uzbek chats low because there is no training data for them yet. OCR uses English/Latin models, so
  Cyrillic screenshots are read less reliably.
- The URL inspector doesn't run JavaScript. A headless browser inside the VM would catch more phishing pages.
