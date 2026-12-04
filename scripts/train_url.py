"""
Step 3b — EXPERIMENTS + TRAINING of the URL (phishing link) model
=================================================================
Same protocol as train_text.py: one fixed split, winner by validation F1,
threshold tuned on validation, test reported once. PLUS a "live" evaluation
on URLs our collect_data.py grabbed TODAY — this shows whether a model
trained on a 2021 dataset still catches 2026 phishing.

Usage:  python scripts/train_url.py [--quick]
"""
import json
import pathlib
import sys
import time

import numpy as np
import pandas as pd
import scipy.sparse as sp

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.features import Standardizer  # noqa: E402
from src.metrics import best_threshold, report  # noqa: E402
from src.models import MLP, LogisticRegression, MajorityBaseline, MultinomialNB, save_model  # noqa: E402
from src.url_features import URL_FEATURE_NAMES, char_ngrams, lexical_matrix  # noqa: E402

QUICK = "--quick" in sys.argv
EP = 4 if QUICK else 12
RES, MOD = ROOT / "results", ROOT / "models"
RES.mkdir(exist_ok=True); MOD.mkdir(exist_ok=True)

df = pd.read_csv(ROOT / "data/processed/url_dataset.csv")
rng = np.random.default_rng(0)
live = df[df.split == "live"].reset_index(drop=True)
live["half"] = rng.random(len(live)) < 0.5           # half A may be added to training (data-version experiment)
tr, va, te = (df[df.split == s].reset_index(drop=True) for s in ("train", "val", "test"))
liveA, liveB = live[live.half].reset_index(drop=True), live[~live.half].reset_index(drop=True)
print(f"train {len(tr)} val {len(va)} test {len(te)} live {len(live)} (A {len(liveA)} / B {len(liveB)})")

L = {k: lexical_matrix(d.url) for k, d in dict(tr=tr, va=va, te=te, A=liveA, B=liveB).items()}
C = {k: char_ngrams(list(d.url)) for k, d in dict(tr=tr, va=va, te=te, A=liveA, B=liveB).items()}
std = Standardizer().fit(L["tr"])
LS = {k: std.transform(v) for k, v in L.items()}
B = {k: sp.hstack([C[k], sp.csr_matrix(LS[k] * 0.3)], format="csr", dtype=np.float32) for k in C}

rows, trained = [], {}


def run(eid, name, changed, model, X, ytr=None, Xtr=None):
    t0 = time.time()
    ytr = tr.label.values if ytr is None else ytr
    Xtr = X["tr"] if Xtr is None else Xtr
    if hasattr(model, "history"):
        model.fit(Xtr, ytr, X["va"], va.label.values)
    else:
        model.fit(Xtr, ytr)
    pva, pte, pB = (model.predict_proba(X[k]) for k in ("va", "te", "B"))
    v, t, lb = report(va.label.values, pva), report(te.label.values, pte), report(liveB.label.values, pB)
    rows.append({"#": eid, "approach": name, "what_changed": changed, "val_f1": v["f1"], "test_f1": t["f1"],
                 "test_precision": t["precision"], "test_recall": t["recall"], "test_auc": t["roc_auc"],
                 "live_f1": lb["f1"], "live_recall": lb["recall"], "live_false_alarm": lb["fpr"],
                 "train_sec": round(time.time() - t0, 1)})
    trained[eid] = (model, pva)
    print(f"[{eid}] {name:<26} {changed:<34} val_f1={v['f1']:.4f} test_f1={t['f1']:.4f} live_f1={lb['f1']:.4f}")


class RuleBaseline:
    """flag if >=2 red-flag lexical features fire (what a simple blacklist-free filter does)"""
    idx = [URL_FEATURE_NAMES.index(n) for n in ("is_ip", "has_at", "suspicious_tld", "shortener", "free_hosting",
                                                "brand_in_sub_or_path", "risky_extension", "punycode")]

    def fit(self, X, y):
        return self

    def predict_proba(self, X):
        return np.minimum((X[:, self.idx] > 0).sum(1) / 2, 1).astype(np.float32)


run(1, "Majority class baseline", "-", MajorityBaseline(), LS)
run(2, "Red-flag rules", ">=2 lexical red flags", RuleBaseline(), L)
run(3, "Naive Bayes (own)", "char n-grams", MultinomialNB(), C)
run(4, "Logistic regression (own)", "25 lexical features only", LogisticRegression(lr=0.05, epochs=EP * 2, verbose=False), {k: sp.csr_matrix(v) for k, v in LS.items()})
run(5, "Logistic regression (own)", "char n-grams only", LogisticRegression(lr=0.02, epochs=EP, verbose=False), C)
run(6, "Logistic regression (own)", "char n-grams + lexical", LogisticRegression(lr=0.02, epochs=EP, verbose=False), B)
run(7, "Neural net MLP (own)", "char+lexical, hidden 64", MLP(hidden=(64,), epochs=EP, patience=3), B)
run(8, "Neural net MLP (own)", "char+lexical, hidden (128,32)", MLP(hidden=(128, 32), dropout=0.5, epochs=EP, patience=3), B)
best_so_far = max(rows[2:], key=lambda r: r["val_f1"])
# data-version experiment: add half of TODAY's collected URLs to training, evaluate on the other half
Xaug = sp.vstack([B["tr"], B["A"]], format="csr")
yaug = np.concatenate([tr.label.values, liveA.label.values])
cls = MLP if "MLP" in best_so_far["approach"] else LogisticRegression
kw = dict(hidden=(128, 32), dropout=0.5, patience=3) if "(128,32)" in best_so_far["what_changed"] else (dict(hidden=(64,), patience=3) if cls is MLP else dict(lr=0.02))
run(9, best_so_far["approach"], "DATA: + live URLs collected today", cls(epochs=EP, verbose=False, **kw), B, ytr=yaug, Xtr=Xaug)

own = [r for r in rows if "(own)" in r["approach"]]
# Selection rule (deployment requirement): phishing changes every day, so the DEPLOYED model must include the
# URLs we collected live. Step 1: choose the architecture by validation F1 (#3-#8). Step 2: deploy that
# architecture retrained with the live URLs (#9), unless that costs more than 2 % validation F1.
best = max(own, key=lambda r: (r["val_f1"]))
if rows[-1]["val_f1"] >= best["val_f1"] - 0.02:
    best = rows[-1]
model, pva = trained[best["#"]]
thr = best_threshold(va.label.values, pva)
for r in rows:
    r["selected"] = "✔" if r is best else ""
if best["#"] < 6:
    raise SystemExit("Selected model does not use char+lexical features; the bot's predictor expects them.")
final_test = report(te.label.values, model.predict_proba(B["te"]), thr)
final_live = report(liveB.label.values, model.predict_proba(B["B"]), thr)
print(f"\nSELECTED #{best['#']} {best['approach']} {best['what_changed']} thr={thr}\n test {final_test}\n live {final_live}")

# data-version experiment: same model without the real Uzbek websites (measured on the SAME test set)
nouz = (tr.source != "uz_benign").values
if (~nouz).any():
    Xn = sp.vstack([B["tr"][nouz], B["A"]], format="csr")
    yn = np.concatenate([tr.label.values[nouz], liveA.label.values])
    run(10, best["approach"], "DATA: without real Uzbek websites", cls(epochs=EP, verbose=False, **kw), B, ytr=yn, Xtr=Xn)
    rows[-1]["selected"] = ""
    m10 = trained[10][0]
    uzte = (te.source == "uz_benign").values
    for name_, mm in (("selected", model), ("without Uzbek data", m10)):
        fa = float((mm.predict_proba(B["te"][uzte]) >= thr).mean())
        print(f"false alarms on UNSEEN real Uzbek websites ({uzte.sum()} URLs), {name_}: {fa:.1%}")
        final_test[f"uz_false_alarm_{'selected' if name_ == 'selected' else 'without_uz'}"] = round(fa, 4)

save_model(MOD / "url_model.npz", model, {"task": "url phishing", "experiment": best, "threshold": thr,
                                          "test_report": final_test, "live_report": final_live,
                                          "lexical_weight": 0.3, "trained": time.strftime("%Y-%m-%d %H:%M")})
np.savez_compressed(MOD / "url_scaler.npz", mu=std.mu, sd=std.sd)

tab = pd.DataFrame(rows)
md = ["# URL model — experiments", "",
      f"train {len(tr)}, val {len(va)}, test {len(te)} (2021 dataset) + live set collected by us: {len(live)} URLs "
      f"(half A may be used for training in #9, half B = {len(liveB)} is ONLY used for evaluation).", "",
      tab.to_markdown(index=False), "",
      f"**Selected:** #{best['#']} {best['approach']} — {best['what_changed']}, threshold {thr}. "
      "Rule: best architecture by validation F1, deployed retrained on the live URLs (phishing drifts daily) unless "
      "that costs > 2 % validation F1.", "",
      "```", json.dumps({"test": final_test, "live": final_live}, indent=1), "```"]
(RES / "url_experiments.md").write_text("\n".join(md) + "\n")
(RES / "url_experiments.json").write_text(json.dumps({"rows": rows, "selected": best, "threshold": thr}, indent=1))
print(tab.to_string(index=False))
