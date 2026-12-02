"""
Step 3 — EXPERIMENTS + TRAINING of the MESSAGE model
====================================================
Runs every approach on the SAME train/val/test split, picks the winner by
VALIDATION F1 (the test set is only used for the final, honest numbers),
tunes its decision threshold on validation, and saves it to models/.

Outputs
  results/text_experiments.md / .json   comparison table (for the slides)
  results/text_*.png                    training curves + confusion matrix
  models/text_model.npz                 weights + vectorizer config + threshold

Usage:  python scripts/train_text.py            (full run, ~5-10 min on a laptop)
        python scripts/train_text.py --quick    (fewer epochs, for testing)
"""
import json
import pathlib
import sys
import time

import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.features import HANDCRAFTED_NAMES, HashingTfidf, Standardizer, handcrafted, hstack  # noqa: E402
from src.metrics import best_threshold, report, threshold_for_fpr  # noqa: E402
from src.models import (MLP, KeywordRuleBaseline, LogisticRegression, MajorityBaseline,  # noqa: E402
                        MultinomialNB, save_model)

QUICK = "--quick" in sys.argv
RES, MOD = ROOT / "results", ROOT / "models"
RES.mkdir(exist_ok=True)
MOD.mkdir(exist_ok=True)
EP = 3 if QUICK else 8

df = pd.read_csv(ROOT / "data/processed/text_dataset.csv").fillna({"text": ""})
tr, va, te = (df[df.split == s].reset_index(drop=True) for s in ("train", "val", "test"))
print(f"train {len(tr)}  val {len(va)}  test {len(te)}")

rows, curves, trained = [], {}, {}


def run(eid, name, changed, model, Xtr, Xva, Xte, ytr=tr.label.values, extra=None):
    t0 = time.time()
    model.fit(Xtr, ytr, Xva, va.label.values) if hasattr(model, "history") else model.fit(Xtr, ytr)
    pva, pte = model.predict_proba(Xva), model.predict_proba(Xte)
    v, t = report(va.label.values, pva), report(te.label.values, pte)
    row = {"#": eid, "approach": name, "what_changed": changed, "val_f1": v["f1"],
           "test_acc": t["accuracy"], "test_precision": t["precision"], "test_recall": t["recall"],
           "test_f1": t["f1"], "test_auc": t["roc_auc"], "test_false_alarm": t["fpr"],
           "train_sec": round(time.time() - t0, 1)}
    rows.append(row)
    if getattr(model, "history", None):
        curves[f"{eid} {name}"] = model.history
    trained[eid] = (model, pva, pte, extra)
    print(f"[{eid}] {name:<28} val_f1={v['f1']:.4f} test_f1={t['f1']:.4f} auc={t['roc_auc']:.4f}  ({row['train_sec']}s)")


# ---------------- features -------------------------------------------------
print("vectorizing (word 1-2 grams only)...")
vw = HashingTfidf(use_chars=False).fit(tr.text)
Xw = [vw.transform(d.text) for d in (tr, va, te)]
Cw = [vw.counts(d.text) for d in (tr, va, te)]
print("vectorizing (word 1-2 grams + char 3-5 grams)...")
vwc = HashingTfidf().fit(tr.text)
Xwc = [vwc.transform(d.text) for d in (tr, va, te)]
Cwc = [vwc.counts(d.text) for d in (tr, va, te)]
H = [handcrafted(list(d.text)) for d in (tr, va, te)]
std = Standardizer().fit(H[0])
Xwch = [hstack(X, std.transform(h)) for X, h in zip(Xwc, H)]

# ---------------- experiments ----------------------------------------------
run(1, "Majority class baseline", "-", MajorityBaseline(), *Xw)
run(2, "Keyword rules", "hand-written spam words", KeywordRuleBaseline(), tr.text.tolist(), va.text.tolist(), te.text.tolist())
run(3, "Naive Bayes (own)", "word counts", MultinomialNB(), *Cw)
run(4, "Naive Bayes (own)", "+ char n-grams", MultinomialNB(), *Cwc)
run(5, "Logistic regression (own)", "word tf-idf", LogisticRegression(epochs=EP, verbose=False), *Xw)
run(6, "Logistic regression (own)", "+ char n-grams", LogisticRegression(epochs=EP, verbose=False), *Xwc)
run(7, "Logistic regression (own)", "+ char n-grams + handcrafted", LogisticRegression(epochs=EP, verbose=False), *Xwch)
run(8, "Logistic regression (own)", "same as 7, no class weights", LogisticRegression(epochs=EP, balanced=False, verbose=False), *Xwch)
run(9, "Neural net MLP (own)", "1 hidden layer (64), dropout .3", MLP(hidden=(64,), epochs=EP), *Xwch)
run(10, "Neural net MLP (own)", "2 hidden layers (128,32), dropout .5", MLP(hidden=(128, 32), dropout=0.5, epochs=EP), *Xwch)
run(11, "Neural net MLP (own)", "1 hidden (64), lr 3e-3, no dropout", MLP(hidden=(64,), lr=3e-3, dropout=0.0, epochs=EP), *Xwch)

# Data-version experiment: what if we only had the classic SMS dataset?
sms = (tr.source == "uci_sms").values
if sms.any():
    vs = HashingTfidf().fit(tr.text[sms])
    Hs = Standardizer().fit(H[0][sms])
    Xs = [hstack(vs.transform(d.text), Hs.transform(h)) for d, h in zip((tr[sms], va, te), (H[0][sms], H[1], H[2]))]
    run(12, "Logistic regression (own)", "DATA: trained on SMS only", LogisticRegression(epochs=EP, verbose=False), *Xs, ytr=tr.label.values[sms])

# Data-version experiment 2: without the Russian + Uzbek data (English-only training data)
en = ~tr.source.isin(["telegram_ru", "uzbek_reviews_ham"]).values
ve = HashingTfidf().fit(tr.text[en])
He = Standardizer().fit(H[0][en])
Xe = [hstack(ve.transform(d.text), He.transform(h)) for d, h in zip((tr[en], va, te), (H[0][en], H[1], H[2]))]
run(14, "Logistic regression (own)", "DATA: English sources only", LogisticRegression(epochs=EP, verbose=False), *Xe, ytr=tr.label.values[en])

# Data-version experiment 3: without the team-added external files (real smishing + Uzbek synthetic)
NEW = ["smishing_imc25", "sms_chua", "uz_synthetic"]
old = ~tr.source.isin(NEW).values
vo = HashingTfidf().fit(tr.text[old])
Ho = Standardizer().fit(H[0][old])
Xo = [hstack(vo.transform(d.text), Ho.transform(h)) for d, h in zip((tr[old], va, te), (H[0][old], H[1], H[2]))]
run(15, "Logistic regression (own)", "DATA: without smishing + Uzbek files", LogisticRegression(epochs=EP, verbose=False), *Xo, ytr=tr.label.values[old])

# Data-version experiment 4: without the normal Uzbek Telegram/support data (hard negatives)
UZHAM = ["uz_telegram_blogs", "uz_support_dialogs"]
nh = ~tr.source.isin(UZHAM).values
vn = HashingTfidf().fit(tr.text[nh])
Hn = Standardizer().fit(H[0][nh])
Xn = [hstack(vn.transform(d.text), Hn.transform(h)) for d, h in zip((tr[nh], va, te), (H[0][nh], H[1], H[2]))]
run(16, "Logistic regression (own)", "DATA: without normal Uzbek Telegram text", LogisticRegression(epochs=EP, verbose=False), *Xn, ytr=tr.label.values[nh])

# Reference: a library implementation, only to check our own code is correct (REUSED, not our model)
try:
    from sklearn.linear_model import LogisticRegression as SkLR

    class SkWrap:
        def __init__(self):
            self.m = SkLR(max_iter=2000, C=10, class_weight="balanced")

        def fit(self, X, y):
            self.m.fit(X, y)
            return self

        def predict_proba(self, X):
            return self.m.predict_proba(X)[:, 1]
    run(13, "sklearn LogisticRegression", "REFERENCE ONLY (library)", SkWrap(), *Xwch)
except ImportError:
    pass

# ---------------- choose the winner on VALIDATION --------------------------
own = [r for r in rows if r["approach"].endswith("(own)") and "DATA:" not in r["what_changed"]]
best = max(own, key=lambda r: r["val_f1"])
model, pva, pte, _ = trained[best["#"]]
thr_f1 = best_threshold(va.label.values, pva)
thr = threshold_for_fpr(va.label.values, pva, max_fpr=0.01)   # operating point: <=1% false alarms on validation
final = report(te.label.values, pte, thr)
final_f1thr = report(te.label.values, pte, thr_f1)
print(f"threshold best-F1={thr_f1} -> test {final_f1thr}")
print(f"threshold FPR<=1%={thr} -> test {final}")
for r in rows:
    r["selected"] = "✔" if r is best else ""
print(f"\nSELECTED: #{best['#']} {best['approach']} ({best['what_changed']}), threshold {thr} -> test {final}")

# per-source breakdown of the winner
per_source = {s: report(te.label.values[m], pte[m], thr) for s in te.source.unique() for m in [(te.source == s).values] if m.sum() > 20}

meta = {"task": "telegram message spam/scam", "experiment": best, "threshold": thr, "test_report": final,
        "threshold_policy": "max recall with <=1% false alarms on validation", "best_f1_threshold": thr_f1,
        "test_report_at_best_f1_threshold": final_f1thr,
        "per_source": per_source, "vectorizer": vwc.state(), "handcrafted": HANDCRAFTED_NAMES,
        "handcrafted_weight": 0.3, "trained": time.strftime("%Y-%m-%d %H:%M")}
save_model(MOD / "text_model.npz", model, meta)
np.savez_compressed(MOD / "text_vectorizer.npz", idf=vwc.idf, std_mu=std.mu, std_sd=std.sd)
print("saved models/text_model.npz + models/text_vectorizer.npz")

# ---------------- write results --------------------------------------------
cols = ["#", "approach", "what_changed", "val_f1", "test_acc", "test_precision", "test_recall", "test_f1", "test_auc", "test_false_alarm", "train_sec", "selected"]
tab = pd.DataFrame(rows)[cols]
md = ["# Message model — experiments", "",
      f"Same split for every row: train {len(tr)}, val {len(va)}, test {len(te)} messages. "
      "Winner chosen by **validation F1** among our own models; test set only reported.", "",
      tab.to_markdown(index=False), "",
      f"**Selected:** #{best['#']} {best['approach']} — {best['what_changed']}. "
      f"Decision threshold: **{thr}** = the lowest threshold that flags at most 1% of normal validation messages "
      f"(best-F1 threshold would be {thr_f1}: test {json.dumps(final_f1thr)}).", "",
      "Final test metrics at that threshold:", "", "```", json.dumps(final, indent=1), "```", "",
      "Per-source test metrics:", "", "```", json.dumps(per_source, indent=1), "```"]
(RES / "text_experiments.md").write_text("\n".join(md) + "\n")
(RES / "text_experiments.json").write_text(json.dumps({"rows": rows, "selected": best, "threshold": thr, "final": final, "curves": curves}, indent=1))

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    for k, h in curves.items():
        ax[0].plot([x["epoch"] for x in h], [x["train_loss"] for x in h], label=k)
        ax[1].plot([x["epoch"] for x in h], [x.get("val_f1", np.nan) for x in h], label=k)
    ax[0].set_title("training loss"); ax[1].set_title("validation F1"); ax[1].legend(fontsize=7)
    fig.tight_layout(); fig.savefig(RES / "text_curves.png", dpi=120)
    fig, ax = plt.subplots(figsize=(8, 4))
    t = tab[tab.approach != "sklearn LogisticRegression"]
    ax.barh([f"{r['#']}. {r['approach']} | {r['what_changed']}" for _, r in t.iterrows()], t.test_f1, color=["#2a6" if s else "#89a" for s in t.selected])
    ax.set_xlabel("test F1 (spam)"); ax.invert_yaxis(); ax.set_xlim(0, 1)
    fig.tight_layout(); fig.savefig(RES / "text_comparison.png", dpi=120)
    cm = np.array([[final["tn"], final["fp"]], [final["fn"], final["tp"]]])
    fig, ax = plt.subplots(figsize=(3.6, 3.2))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center")
    ax.set_xticks([0, 1], ["pred ham", "pred spam"]); ax.set_yticks([0, 1], ["true ham", "true spam"])
    ax.set_title("selected model, test"); fig.tight_layout(); fig.savefig(RES / "text_confusion.png", dpi=120)
except Exception as e:
    print("plotting skipped:", e)
print(tab.to_string(index=False))
