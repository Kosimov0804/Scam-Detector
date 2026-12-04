"""
Step 2 — CLEANING, LABELLING, FORMATTING
=======================================
Input : data/raw/*  (from collect_data.py) + data/collected/*.csv (our own data)
Output: data/processed/text_dataset.csv   text messages  (label 1 = spam/scam)
        data/processed/url_dataset.csv    URLs           (label 1 = phishing/malware)
        data/processed/CLEANING_REPORT.md  every step with counts + before/after examples

Pipeline for messages
  1. load each source, map its labels to 0/1, keep the source name
  2. clean_text()   (src/textclean.py – the SAME function the bot uses)
  3. drop empty / 1-word-after-cleaning messages
  4. resolve label conflicts: same cleaned text labelled both spam and ham -> drop
  5. de-duplicate ACROSS sources (the Telegram dataset already contains many SMS
     messages – without this step test messages leak into training!)
  6. GROUPED, stratified 70/15/15 train/val/test split with a fixed seed:
     messages generated from the same template (Uzbek synthetic set, near-copy
     smishing campaigns) always land in the SAME split, so the test set measures
     generalisation to unseen templates instead of memorised ones.

External files (data/external/, added by the team; see README "Reuse disclosure"):
  real_spam.csv          real English smishing (IMC25, Agarwal et al. 2025 + S. Chua)
  uz_spam_synthetic.csv  synthetic Uzbek Telegram scams (36 templates)
  train.csv / test.csv   NOT used: re-packaged copy of the UCI SMS data we already have

Usage:  python scripts/prepare_data.py
"""
import io
import json
import pathlib
import random
import re
import sys
import zipfile
from urllib.parse import urlparse

import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.textclean import clean_text  # noqa: E402

RAW, COLLECTED, OUT = ROOT / "data/raw", ROOT / "data/collected", ROOT / "data/processed"
EXTERNAL = ROOT / "data/external"
SEED = 42
LOG = []


def log(s=""):
    print(s)
    LOG.append(s)


UZ_DIGRAPHS = [("o'", "ў"), ("g'", "ғ"), ("sh", "ш"), ("ch", "ч"), ("yo", "ё"), ("yu", "ю"), ("ya", "я"), ("ts", "ц")]
UZ_LETTERS = dict(zip("abdefghijklmnopqrstuvxyz", "абдефгҳижклмнопқрстувхйз"))


def uz_latin_to_cyrillic(text: str) -> str:
    """Uzbek is written in Latin AND Cyrillic; scammers use both. Used only to AUGMENT training rows."""
    t = re.sub(r"[ʻʼ’‘`´]", "'", text)
    out = []
    for word in re.split(r"(\s+)", t):
        low = word.lower()
        if low.startswith("e"):
            low = "э" + low[1:]
        for a, b in UZ_DIGRAPHS:
            low = low.replace(a, b)
        low = "".join(UZ_LETTERS.get(c, c) for c in low).replace("'", "ъ")
        out.append(low.capitalize() if word[:1].isupper() else low)
    return "".join(out)


def grouped_split(df, seed=SEED, val=0.15, test=0.15):
    """Stratified by label; whole groups (templates) go to one split. Ungrouped rows are groups of 1."""
    rng = np.random.default_rng(seed)
    split = pd.Series("train", index=df.index, dtype=object)
    for lab in (0, 1):
        sub = df[df.label == lab]
        sizes = sub.groupby("group").size()
        groups = sizes.index.to_numpy()
        rng.shuffle(groups)
        n = len(sub)
        done, target = 0, {"test": n * test, "val": n * (test + val)}
        assign = {}
        for g in groups:
            assign[g] = "test" if done < target["test"] else "val" if done < target["val"] else "train"
            done += sizes[g]
        split[sub.index] = sub.group.map(assign)
    return split.values


# ---------------------------------------------------------------------------
def load_messages() -> pd.DataFrame:
    frames = []
    tg = pd.read_csv(RAW / "telegram_spam_ham.csv")
    frames.append(pd.DataFrame({"text_raw": tg.text, "label": (tg.text_type == "spam").astype(int), "source": "telegram_hf"}))

    with zipfile.ZipFile(RAW / "sms_spam.zip") as z:
        raw = z.read("SMSSpamCollection").decode("utf-8", errors="replace")
    rows = [l.split("\t", 1) for l in raw.splitlines() if "\t" in l]
    frames.append(pd.DataFrame({"text_raw": [r[1] for r in rows], "label": [int(r[0] == "spam") for r in rows], "source": "uci_sms"}))

    ru = pd.read_parquet(RAW / "telegram_ru_spam.parquet")
    frames.append(pd.DataFrame({"text_raw": ru.text, "label": ru.label.astype(int), "source": "telegram_ru"}))

    # No public Uzbek spam dataset exists. Without ANY Uzbek text the model learns
    # "unfamiliar language => spam". We add a sample of real Uzbek app reviews as
    # examples of normal (ham) Uzbek text. Uzbek SPAM must come from our own collection.
    uz = pd.read_parquet(RAW / "uzbek_reviews.parquet")
    uz = uz[uz.normalized_review_text.str.split().str.len() >= 5].sample(4000, random_state=SEED)
    frames.append(pd.DataFrame({"text_raw": uz.normalized_review_text, "label": 0, "source": "uzbek_reviews_ham"}))

    # Normal Uzbek Telegram text (ham). Long channel posts are cut into chat-sized pieces;
    # all pieces of one post share a group so they never straddle train/test.
    blogs = RAW / "uz_telegram_blogs.parquet"
    if blogs.exists():
        posts = pd.read_parquet(blogs, columns=["text"]).sample(4500, random_state=SEED)
        pieces, groups = [], []
        for pid, post in zip(posts.index, posts.text.astype(str)):
            sents = [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n+", post) if len(x.strip()) > 15]
            chunk, n = "", 0
            for sent in sents:
                if len(chunk) + len(sent) > 260 and chunk:
                    pieces.append(chunk); groups.append(f"blog:{pid}"); chunk, n = "", n + 1
                    if n >= 2:
                        break
                chunk = (chunk + " " + sent).strip()
            if chunk and n < 2:
                pieces.append(chunk); groups.append(f"blog:{pid}")
        frames.append(pd.DataFrame({"text_raw": pieces, "label": 0, "source": "uz_telegram_blogs", "group": groups}))
    dlg = RAW / "uz_support_dialogs.parquet"
    if dlg.exists():
        d = pd.read_parquet(dlg)
        turns = [(m["content"][:300], f"dlg:{i}") for i, msgs in enumerate(d.messages) for m in msgs]
        frames.append(pd.DataFrame({"text_raw": [t for t, _ in turns], "label": 0, "source": "uz_support_dialogs",
                                    "group": [g for _, g in turns]}))

    # ---- external files provided by the team ------------------------------------
    rs = EXTERNAL / "real_spam.csv"
    if rs.exists():
        d = pd.read_csv(rs)
        src = np.where(d.source.str.contains("IMC25", na=False), "smishing_imc25", "sms_chua")
        frames.append(pd.DataFrame({"text_raw": d.text, "label": (d.label == "spam").astype(int), "source": src,
                                    "group": "rs:" + d.template_group.astype(str)}))
    uzs = EXTERNAL / "uz_spam_synthetic.csv"
    if uzs.exists():
        d = pd.read_csv(uzs)
        frames.append(pd.DataFrame({"text_raw": d.text, "label": (d.label == "spam").astype(int), "source": "uz_synthetic",
                                    "group": "uz:" + d.template_id.astype(str)}))

    # our own collected data (screenshots typed in, forwarded spam, bot /report submissions ...)
    for f in sorted(COLLECTED.glob("*.csv")):
        if "TEMPLATE" in f.name:
            continue
        c = pd.read_csv(f)
        if not {"text", "label"} <= set(c.columns):
            log(f"  ! {f.name}: needs columns text,label – skipped")
            continue
        lab = c.label.astype(str).str.lower().map({"spam": 1, "scam": 1, "phishing": 1, "1": 1, "ham": 0, "safe": 0, "0": 0})
        frames.append(pd.DataFrame({"text_raw": c.text, "label": lab, "source": "collected:" + f.stem}))
    df = pd.concat(frames, ignore_index=True)
    if "group" not in df:
        df["group"] = np.nan
    df["group"] = df.group.fillna(pd.Series("row:" + df.index.astype(str), index=df.index))
    df = df[df.label.notna()].copy()
    df["label"] = df.label.astype(int)
    df["text_raw"] = df.text_raw.astype(str)
    return df


def build_text_dataset():
    log("# Cleaning report\n")
    log("## 1. Messages (spam / scam text)\n")
    df = load_messages()
    log("| source | rows | spam | ham |\n|---|---|---|---|")
    for s, g in df.groupby("source"):
        log(f"| {s} | {len(g)} | {g.label.sum()} | {(g.label == 0).sum()} |")
    n0 = len(df)

    df["text"] = df.text_raw.map(clean_text)

    log("\n### Before -> after cleaning (examples)\n")
    ex = df[df.text_raw.str.contains(r"[A-Z]|http|[^\x00-\x7f]", regex=True)].sample(8, random_state=3)
    for r in ex.itertuples():
        log(f"- `{r.text_raw[:110]!r}`\n  -> `{r.text[:110]!r}`")

    df = df[df.text.str.split().str.len() >= 2]
    log(f"\n- removed empty / single-word messages: {n0 - len(df)}")

    n1 = len(df)
    conflicts = df.groupby("text").label.nunique()
    conflicts = set(conflicts[conflicts > 1].index)
    df = df[~df.text.isin(conflicts)]
    log(f"- removed messages whose identical text had BOTH labels (label noise): {n1 - len(df)}")

    n2 = len(df)
    dup_cross = df[df.duplicated("text", keep=False)].groupby("text").source.nunique().gt(1).sum()
    df = df.drop_duplicates("text", keep="first")
    log(f"- removed duplicates: {n2 - len(df)}  (of which {dup_cross} texts appeared in more than one source)")

    df = df.reset_index(drop=True)
    df["split"] = grouped_split(df)
    # augmentation (train split only, so validation/test stay 100 % real/original):
    # every Uzbek scam AND the same number of normal Uzbek messages also appear in Cyrillic
    uz_spam = df[(df.source == "uz_synthetic") & (df.split == "train")]
    uz_ham = df[df.source.isin(["uzbek_reviews_ham", "uz_support_dialogs"]) & (df.split == "train")]
    uz_ham = uz_ham.sample(min(len(uz_ham), len(uz_spam)), random_state=SEED)
    aug = pd.concat([uz_spam, uz_ham]).copy()
    aug["text_raw"] = aug.text_raw.map(uz_latin_to_cyrillic)
    aug["text"] = aug.text_raw.map(clean_text)
    aug["source"] = aug.source + "_cyr_aug"
    aug["group"] = aug.group + "_cyr"
    df = pd.concat([df, aug[~aug.text.isin(set(df.text))]], ignore_index=True)
    log(f"- augmentation: {len(uz_spam)} Uzbek scams + {len(uz_ham)} normal Uzbek messages transliterated to Cyrillic (train only)")
    log(f"  example: `{uz_spam.text_raw.iloc[0][:80]}` -> `{uz_latin_to_cyrillic(uz_spam.text_raw.iloc[0])[:80]}`")
    for src in ("uz_synthetic", "smishing_imc25"):
        g = df[df.source == src]
        if len(g):
            tr_g, te_g = set(g[g.split == "train"].group), set(g[g.split == "test"].group)
            log(f"- {src}: {g.group.nunique()} templates/groups, {len(te_g)} held out for test, "
                f"overlap train/test templates: {len(tr_g & te_g)}")
    for f in ("train.csv", "test.csv"):
        if (EXTERNAL / f).exists():
            log(f"- data/external/{f}: NOT used — a re-packaged copy of the UCI SMS Spam Collection already included")
    log(f"\n**Final: {len(df)} messages, spam rate {df.label.mean():.1%}**\n")
    log("| split | rows | spam |\n|---|---|---|")
    for s in ("train", "val", "test"):
        g = df[df.split == s]
        log(f"| {s} | {len(g)} | {g.label.sum()} |")
    df[["text_raw", "text", "label", "source", "group", "split"]].to_csv(OUT / "text_dataset.csv", index=False)


# ---------------------------------------------------------------------------
def normalise_url(u: str) -> str:
    u = str(u).strip()
    if not u.lower().startswith(("http://", "https://")):
        u = "http://" + u
    return u


def build_url_dataset():
    log("\n## 2. URLs (phishing / malware links)\n")
    tr = pd.read_parquet(RAW / "phishing_url_train.parquet")[["url", "status"]]
    te = pd.read_parquet(RAW / "phishing_url_test.parquet")[["url", "status"]]
    tr["split"], te["split"] = "train", "test"
    base = pd.concat([tr, te])
    base = pd.DataFrame({"url": base.url, "label": (base.status == "phishing").astype(int), "source": "phishing_url_hf", "split": base.split})
    rng = np.random.default_rng(SEED)
    trn = base.index[base.split == "train"]
    base.loc[base.split == "train", "split"] = np.where(rng.random(len(trn)) < 0.15, "val", "train")

    # live data collected TODAY (or accumulated snapshots): fresh threats + popular benign sites
    live = []
    for f in sorted((RAW / "snapshots").glob("*/openphish_feed.txt")) or [RAW / "openphish_feed.txt"]:
        if f.exists():
            live += [(u, 1, "openphish_live") for u in f.read_text().split()]
    for f in sorted((RAW / "snapshots").glob("*/urlhaus_recent.json")):
        try:
            live += [(x["url"], 1, "urlhaus_live") for x in json.loads(f.read_text()).get("urls", [])]
        except Exception:
            pass
    n_bad = len(live)
    with zipfile.ZipFile(RAW / "tranco_top1m.zip") as z:
        full = pd.read_csv(io.BytesIO(z.read(z.namelist()[0])), header=None, names=["rank", "domain"])
    top = full.domain[:100000].tolist()
    doms = top[:20000]
    uz_all = full[full.domain.str.endswith(".uz")]
    # reputation list used at prediction time (src/predictor.py): popular domains get their score capped.
    # Country sites rank low worldwide, so ALL .uz domains of the Tranco top 1M are included too.
    (ROOT / "models").mkdir(exist_ok=True)
    import gzip
    rep = full[:100000]
    rep = pd.concat([rep, uz_all[uz_all["rank"] > 100000]])
    with gzip.open(ROOT / "models" / "popular_domains.txt.gz", "wt") as f:
        f.write("\n".join(f"{d}\t{r}" for r, d in zip(rep["rank"], rep.domain)))
    log(f"- saved reputation list: Tranco top 100k + {int((uz_all['rank'] > 100000).sum())} more .uz domains "
        f"from the top 1M -> models/popular_domains.txt.gz")
    random.seed(SEED)
    paths = ["", "", "", "about", "news/2026/11/article-12345", "search?q=telegram", "login", "account/settings", "products/item/88231", "help/faq"]
    live += [(f"https://{random.choice(['', 'www.'])}{d}/{random.choice(paths)}", 0, "tranco_benign") for d in random.sample(doms, max(n_bad, 300))]
    live = pd.DataFrame(live, columns=["url", "label", "source"])
    live["split"] = "live"
    log(f"- live collection: {n_bad} malicious URLs (OpenPhish/URLhaus) + {(live.label == 0).sum()} benign (Tranco top sites)")

    # Real Uzbek websites (Tranco top-1M .uz domains: banks, shops, news, universities, state services) as
    # LEGITIMATE examples. Without them the model learned "bank / card in a URL = phishing" and flagged
    # kapitalbank.uz. Split BY DOMAIN, so the test set only has Uzbek sites never seen in training.
    UZ_PATHS = ["", "uz", "ru", "en", "oz", "uz/news/2026/12/04/yangilik-123", "ru/about", "uz/physical/cards/",
                "ru/credits/microloan", "uz/services", "oz/contacts", "uz/vacancies", "ru/product/12345", "uz/login",
                "ru/promo/akciya-dekabr", "uz/page/faq", "news/12345", "uz/branches", "ru/deposits", "uz/online-services"]
    rng_uz = random.Random(SEED)
    uz_rows = []
    for d in uz_all.domain:
        r = rng_uz.random()
        split = "test" if r < 0.15 else "val" if r < 0.30 else "train"
        for path in ["", *rng_uz.sample(UZ_PATHS[1:], 2)]:
            uz_rows.append((f"https://{rng_uz.choice(['', 'www.'])}{d}/{path}", 0, "uz_benign", split))
    uz_df = pd.DataFrame(uz_rows, columns=["url", "label", "source", "split"])
    log(f"- real Uzbek websites as legitimate URLs: {len(uz_all)} .uz domains -> {len(uz_df)} URLs (split by domain)")
    base = pd.concat([base, uz_df], ignore_index=True)

    df = pd.concat([base, live], ignore_index=True)
    df["url"] = df.url.map(normalise_url)
    n = len(df)
    df = df.drop_duplicates("url")
    log(f"- removed duplicate URLs: {n - len(df)}")
    log(f"\n**Final: {len(df)} URLs**\n\n| split | rows | malicious |\n|---|---|---|")
    for s in ("train", "val", "test", "live"):
        g = df[df.split == s]
        log(f"| {s} | {len(g)} | {g.label.sum()} |")
    df.to_csv(OUT / "url_dataset.csv", index=False)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    COLLECTED.mkdir(parents=True, exist_ok=True)
    build_text_dataset()
    build_url_dataset()
    (OUT / "CLEANING_REPORT.md").write_text("\n".join(LOG) + "\n")
    print(f"\nwrote {OUT.relative_to(ROOT)}/CLEANING_REPORT.md")
