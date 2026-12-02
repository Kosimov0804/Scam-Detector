# Presentation & team guide (mapped to the IUT AI grading criteria)

## Suggested split of work (every member must be able to explain their part — Q&A is individual, 20 pts)

| Member | Owns | Files | Should be ready to explain |
|---|---|---|---|
| A | Data collection + own data | `scripts/collect_data.py`, `data/collected/` | where every source comes from, live feed snapshots, collecting Uzbek/Russian scam messages, `/report` |
| B | Cleaning & preparation | `src/textclean.py`, `scripts/prepare_data.py` | NFKC fancy fonts, leet-speak, why de-dup across sources (leakage!), why same cleaning in bot |
| C | Models from scratch | `src/models.py`, `src/features.py`, `src/metrics.py` | hashing trick, tf-idf, NB vs LR vs MLP, backprop, lazy sparse Adam, early stopping, F1/AUC |
| D | Experiments | `scripts/train_text.py`, `scripts/train_url.py`, `results/` | comparison table, why winner chosen on **validation**, threshold tuning, data-version experiments |
| E | Sandbox VM + bot | `sandbox/`, `bot/bot.py` | why a VM, `-snapshot`, firewall to host, static APK/EXE analysis, Telegram-bot-token exfiltration |

Commit regularly from **each member's own GitHub account**; the graders look at the history.

## Slides (course structure)

1. **Title**: "Telegram Scam Shield: AI spam detection + sandbox VM for links and files", members + IDs,
   one sentence: *"A Telegram bot that tells you if a message, link or file is a scam — and opens dangerous things only inside a disposable virtual machine."*
2. **Problem**: fake prizes, "Telegram Premium" bots, `.apk` files that steal SMS codes and take over Telegram / bank accounts.
   AI connection: text classification + URL classification.
3. **Solution**: the architecture diagram from the README (bot → models → sandbox VM).
4. **Methodology**: datasets (reused, disclosed) + our live collection; preprocessing pipeline; features; 3 model families written
   from scratch; sandbox analysis. Mark *built by us* vs *reused* (README table).
5. **Challenges** (good real ones from this project):
   - Datasets in different formats (one was already lower-cased with links replaced by "url") → model learned *source*, not spam
     → one shared normalisation function.
   - 2,939 texts appeared in two datasets → test leakage → cross-source de-duplication.
   - Model flagged **any Russian text** as spam (only spam was non-English) → added Russian Telegram chat data and Uzbek ham text.
   - Signed feature hashing produced exact zeros → `log(0)` → NaN training loss → `eliminate_zeros()`.
   - A model trained on a 2021 URL dataset missed 2026 phishing → added URLs we collected live.
   - 125 MB model file > GitHub limit → float16 storage + zero weights for never-seen features.
   - URLhaus feed started requiring an API key (Oct 2026) → made it optional.
   - Uzbek synthetic spam comes from only 36 templates → split by template so the test only has unseen templates.
   - Anonymised datasets use tags like `<PHONE>` → mapped to the same tokens as real numbers so tags aren't a spam signal.
   - Smishing data is all spam → legitimate delivery/bank notices get flagged; need to collect real ones as ham.
   - **False alarms on our own safe group chats** (screenshots): traced to (1) parser merging header/pinned/names/quotes,
     (2) Google-Forms links all labelled phishing in the URL data, (3) no normal Uzbek text, (4) best-F1 threshold.
     Fixed each (README "Reducing false alarms"), measured with `tests/eval_screenshots.py`: 3/5 → 5/5 correct (both safe groups were false alarms before).
6. **Experiments & results**: tables in `results/text_experiments.md` and `results/url_experiments.md`, plots `results/*.png`.
7. **Live demo** (switch to Telegram):
   1. normal message → ✅
   2. "Telegram Premium FREE … t.me/…Bot" → ⛔ with reasons
   3. Russian/Uzbek scam text with an `.apk` link → ⛔
   4. send `demo_samples/photo.jpg.exe` (harmless, made by `scripts/make_demo_samples.py`) → ⛔ "double extension" (analysed inside the VM)
   5. send a **screenshot** of a "wrong number" chat ("Siz Raxmatmisiz?" … "Mening ismim Linda, Tayvandanman") → ⛔ with
      red flags (fake identity: account "Lawrence Mitchell" vs "Linda") and the rebuilt conversation
   6. `/about` → shows model metrics + "sandbox online"
   7. reply `/report spam` → it's saved to our dataset
8. **Conclusion**: what works, the limitations (static analysis only, few Uzbek spam examples), and future work
   (Android emulator for dynamic APK analysis, headless browser in the VM, more Uzbek data).

## Demo checklist (do it the day before on the presenting laptop)
- `./sandbox/vm/start_vm.sh` → "ready"
- `.venv/bin/python bot/bot.py` → "bot is running"
- phone has the bot open; test messages saved in "Saved Messages" for quick forwarding
- record a backup screen video
