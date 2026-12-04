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

## How links are checked

Every link in a message, screenshot, caption or protected chat goes one of three ways:

| Link | What happens |
|---|---|
| 🏛 official government website (`*.gov.uz`, `my.gov.uz`, `soliq.uz`, `lex.uz`, `cbu.uz`, … and other countries' `.gov`) | trusted, not opened — **exact domain match**, so `my-gov.uz`, `gov-kompensatsiya.top`, `soliq.uz.secure-login.xyz` are *not* trusted |
| 📢 Telegram channel or post (`t.me/<channel>`, `t.me/<channel>/<post>`) | the VM reads the public page: name, ✔️ verified, subscribers, recent posts (or that one post). Every post is scored by the message model and **every link inside the posts is checked too** (one level deep) |
| 🌐 any other website | URL model + reputation layer, and the page is opened in the sandbox VM |

Bots (`t.me/…bot`) and private invite links are reported but not opened. Up to 5 links per message are checked in parallel.

**Training on links (2026-12-04):** the URL data had almost no legitimate Uzbek sites, so the model flagged real banks
(`kapitalbank.uz/…/cards/` 99 %). We added the 712 real `.uz` domains of the Tranco top 1M as legitimate URLs (split by
domain) and extended the reputation list to all of them. False alarms on **unseen** real Uzbek websites: 22.6 % → **0 %**;
fresh live phishing F1 0.95; look-alikes (`click-uz.top`, `soliq-uz.online`, `my-gov.uz.kompensatsiya.click`) still caught.

## Chat protection for all your chats (Telegram Chat Automation)

Telegram → Settings → **Telegram Business → Chatbots** → add the bot and choose which chats it may see
(Telegram Business / Premium feature). Then:

* every message **other people** send you is checked: text (model + rules), links (opened in the sandbox VM),
  files (static analysis in the VM), pictures (OCR in the VM) and the last 12 messages of that chat
  (wrong-number opener, fake identity, move to another app, requests for codes…);
* the bot **never writes into your chats**: alerts arrive only in your private chat with the bot, with
  🗑 *Delete this message* (needs the “Delete received messages” right), ✅ *It's safe*, 🚩 *It's a scam*
  (both saved to `data/collected/bot_reports.csv` as new training data);
* safe messages produce no alert; your own messages are never judged; `/protection` shows the status;
* **every file except pictures** is checked in the VM and you always get the result (✅ / ⚠️ / ⛔); pictures are skipped,
  but a program disguised as a picture (`photo.jpg.exe`) is still checked;
* never checked: messages from this bot itself (its alerts are trusted) and from any Telegram bot;
* **one card per chat**: new findings from the same chat within 30 minutes update that card instead of sending new
  messages; a message that arrives twice (two connections, edits) is handled once.

Code: `bot/business.py`. Connection state is stored in `.business_state.json` (git-ignored); chat history only in memory.

## Deploying to a free server

See **[DEPLOY.md](DEPLOY.md)**: Render free (one click via `render.yaml`, lite: no screenshot OCR, sleeps when idle)
or your own free server with `docker compose` (full version, always on). Memory use of the bot in the cloud: ~180 MB,
peak ~350 MB with an analysis running (the big model layer is kept in float16 and only the needed rows are used).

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
| `bot/business.py` | Chat Automation: watches your private chats, alerts only you, delete / safe / scam buttons | team |
| `tests/eval_screenshots.py` | screenshot regression test (expected verdicts in `tests/screenshots/expected.json`; the screenshots themselves are private and not in the repo) | team |
| `src/chat_screenshot.py` | rebuilds a conversation from a **chat screenshot** (who wrote what via position / bubble colour) + chat scam patterns (wrong-number opener, fake identity, pivot to investment…) | team |
| `sandbox/analyzer/image_ocr.py` | screenshot OCR inside the VM (RapidOCR engine) + bubble-colour sampling | team (OCR engine reused) |
| `sandbox/analyzer/` | static file analyzer, URL inspector, HTTP API (runs in VM) | team |
| `sandbox/vm/` | QEMU VM build/start/stop scripts, cloud-init, firewall | team |
| `notebooks/…colab.ipynb` | whole training pipeline for Google Colab | team |

## Experiments

Full tables: `results/text_experiments.md` and `results/url_experiments.md` (regenerated on every training run).

**Key results (run of 2026-12-02; test set = 10,870 messages; templates/posts never seen in training)**

| | Selected model | Result |
|---|---|---|
| Messages (72k msgs: EN + RU + UZ Latin/Cyrillic) | own MLP, 2 hidden layers (128, 32), dropout 0.5; threshold = ≤ 1 % false alarms on validation | model: precision **0.987**, recall 0.962, F1 0.974, false alarms **0.86 %** |
| Whole bot (model + reputation + rules) | — | false alarms **0.80 %**, spam caught **97.2 %**; unseen Uzbek scam templates **201/202** |
| Links (14,165 URLs incl. 2,136 real Uzbek) | own MLP + live URLs we collected + reputation layer + government allowlist | F1 **0.94**; fresh live phishing F1 **0.95**; unseen real Uzbek sites: **0 %** false alarms |
| Chat screenshots (`tests/eval_screenshots.py`) | parser + per-message scoring + read ticks | **6/6** (before the fixes: 3/5, both safe group chats were false alarms) |

Data experiments (same test set): SMS data only F1 0.72 · English only 0.86 · without the smishing + Uzbek scam files 0.91 ·
without normal Uzbek Telegram text 0.97 (but then normal Uzbek messages get flagged). Adding the Russian and Uzbek data
also fixed a real bug: before, any Russian text was flagged as spam.
- **Message model:** majority baseline, keyword rules, Naive Bayes (2 feature sets), Logistic Regression
  (4 variants), MLP (3 architectures), a **data-version** experiment (SMS-only data, and English-only data, vs. the full multilingual data), and sklearn
  as a reference check of our implementation.
- **URL model:** majority baseline, red-flag rules, Naive Bayes, Logistic Regression (3 feature sets), MLP (2 architectures),
  and a **data-version** experiment that adds the phishing URLs we collected live and evaluates on held-out live URLs.

## Reducing false alarms (what we changed and why)

Early versions flagged normal group chats. We traced every false alarm and fixed the cause, guided by the literature:

| Problem we saw | Fix | Basis |
|---|---|---|
| Spam filters are judged by false alarms, but we picked the best-F1 threshold | threshold = lowest value that flags **≤ 1 % of normal validation messages** | Yih, Goodman & Hulten, *Learning at Low False Positive Rates*, CEAS 2006; Blanzieri & Bryl, *ML for e-mail spam filtering* (1 % FPR requirement) |
| Every Google-Forms link in the URL data was phishing → `forms.gle` scored 99 % | reputation layer: popular domains (Tranco top 100k) are capped; form services get an info note; **free hosting (pages.dev, vercel…) is never trusted** because abuse sits on their sub-paths | PhreshPhish (2025): precision first; CNSM 2024 *Spotting the Hook*: domain-level labels on shared hosting cause false positives |
| No normal Uzbek Telegram text → Uzbek ≈ spam | +7k Uzbek Telegram-channel snippets (UzCrawl) and +1.8k Uzbek customer-support turns about cards/banks/delivery (hard negatives) | "hard ham": legitimate messages on scam topics |
| Uzbek written 6 ways (o' o‘ oʻ o’ …) and in two scripts | apostrophes normalised; training Uzbek scams **and** the same number of normal Uzbek messages also added in Cyrillic (train split only) | data augmentation |
| Model alone must be ≥ 80 % sure (strict threshold) | two-stage: a medium score (60–80 %) counts only with an independent signal (asks for data, link, bot, file); "tell me the SMS code" is always flagged — no real bank asks for it | Yih et al. 2006 two-stage idea; Central Bank of Uzbekistan warnings |
| Group screenshots were merged into one "message" (header, pinned bar, names, quotes) | parser keeps only text on message-bubble colours, reads sender names by text colour, scores **each group message separately**, DM-only rules off in groups | — (our design, tested with `tests/eval_screenshots.py`) |
| OCR dropped Russian lines | PP-OCRv5 *eslav* model reads Latin + Cyrillic | RapidOCR model list |
| Your OWN messages in a screenshot were judged as if a stranger sent them (forwarded Notcoin referral = "scam") | read-receipt ticks (✓/✓✓, drawn only on your messages) are detected next to each timestamp in the VM and decide who wrote what; Saved Messages = yours; your messages are never scored, links you sent are still opened in the VM and reported as information | — |
| Links in screenshots were only judged by the URL model, and OCR misread `docs.google.com` as `docs.g00gle.com` (looks like a typosquat) | **every link** (text, screenshot, caption; up to 5) is opened in the sandbox VM; small screenshots are enlarged 2× before OCR; split links are re-joined; if the literal domain does not exist but an OCR-corrected one (0→o, 1→l, rn→m) is a popular site, the corrected link is checked — a *registered* look-alike stays flagged | — |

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
| [tahrirchi/uz-crawl](https://huggingface.co/datasets/tahrirchi/uz-crawl) (`telegram_blogs`) | ~7k snippets of Uzbek Telegram channel posts as normal text | Apache-2.0 |
| [AsrorAsr/uzbek-customer-support-dialogs](https://huggingface.co/datasets/AsrorAsr/uzbek-customer-support-dialogs) | 1.8k Uzbek support turns (cards, refunds, delivery) as normal text | Apache-2.0 |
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
