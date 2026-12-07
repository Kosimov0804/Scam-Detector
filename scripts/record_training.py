"""
Record a REAL training run of the message model and turn it into an animated page (docs/training.html).

It trains the selected network (experiment #10: 2 hidden layers of 128 and 32, dropout 0.5, same seed) on the same data
as scripts/train_text.py and takes ~100 snapshots on the way. Nothing in models/ or results/ is changed.

What a line / dot on the page means
  With ReLU the network is linear for one given message, so its raw score can be split exactly into paths.
  A line shows how much that connection pushes the answer towards "scam" (+) or "normal" (-) for the chosen message.
  Word dots hold the word and its letter groups; word pairs, hand-crafted features and biases are not drawn.

Usage:  python scripts/record_training.py            train (~4 min) and build the page
        python scripts/record_training.py --page     only rebuild the page from the last recording
"""
import base64
import json
import pathlib
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TEMPLATE, PAGE = ROOT / "scripts/training_view.html", ROOT / "docs/training.html"
REC = ROOT / "results/training_recording.json"

# invented examples (not from the dataset): label 1 = scam, 0 = normal
EXAMPLES = [("Tabriklaymiz! Siz iPhone yutdingiz, kartangiz raqamini yuboring", 1),
            ("Salom, ertaga soat nechada darsga kelasan", 0),
            ("Kartangiz bloklandi, SMS kodni tezda bizga yuboring", 1),
            ("Onam bozorga ketdi, kechqurun telefon qilaman", 0),
            ("Earn $500 from home, join our channel now", 1),
            ("Can you send me the lecture notes please", 0)]
N_WORDS, SHOW1, SHOW2, N_CHECK = 8, 16, 12, 2000


def snapshot_steps(per_epoch: int, epochs: int) -> set[int]:
    """Dense at the start, where almost everything is learnt."""
    s = set(range(0, 40, 2)) | set(range(40, per_epoch, 12)) | set(range(per_epoch, per_epoch * epochs + 1, 40))
    return s | {per_epoch * e for e in range(epochs + 1)}


def record():
    import pandas as pd
    from src.features import HashingTfidf, Standardizer, _h, handcrafted, hstack
    from src.metrics import report
    from src.models import MLP
    from src.textclean import clean_text

    df = pd.read_csv(ROOT / "data/processed/text_dataset.csv").fillna({"text": ""})
    tr, va, te = (df[df.split == s].reset_index(drop=True) for s in ("train", "val", "test"))
    texts = [clean_text(t) for t, _ in EXAMPLES]
    assert not set(texts) & set(tr.text), "an example message is in the training data"
    print("vectorizing...")
    vec = HashingTfidf().fit(tr.text)
    std = Standardizer().fit(handcrafted(list(tr.text)))
    X = [hstack(vec.transform(t), std.transform(handcrafted(list(t)))) for t in (tr.text, va.text, te.text, texts)]
    Xtr, Xva, Xte, Xex = X
    pick = np.random.default_rng(1).permutation(len(va))[:N_CHECK]           # fixed validation messages for the live score
    Xck, yck = Xva[pick], va.label.values[pick]

    # every hashed feature belongs to the word(s) it was cut from; a feature shared by words is split between them
    words, owners = [], []
    for i, t in enumerate(texts):
        ws = t.split()[:N_WORDS]
        assert len(t.split()) <= N_WORDS, t
        own = {}
        for k, w in enumerate(ws):
            for g in vec._grams(w):
                own.setdefault(_h(g) % vec.n_features, set()).add(k)
        row = Xex[i]
        val = dict(zip(row.indices, row.data))
        M = [[(j, val[j] / len(ks)) for j, ks in own.items() if k in ks and j in val] for k in range(len(ws))]
        words.append(ws)
        owners.append(M)

    frames = []

    class Recorder(MLP):
        step = 0

        def _forward(self, X, train=False, rng=None):
            if train:
                if self.step in self.wanted:
                    self.snap()
                self.step += 1
            return super()._forward(X, train, rng)

        def snap(self):
            p = self.predict_proba(Xck)
            f = {"step": self.step, "acc": float(np.mean((p >= 0.5) == yck)), "wrong": int(np.sum((p >= 0.5) != yck)),
                 "loss": float(-np.mean(yck * np.log(p + 1e-7) + (1 - yck) * np.log(1 - p + 1e-7))), "ex": []}
            probs, acts, _ = self._forward(Xex)
            z1, z2, h1, h2 = acts[0][1], acts[1][1], acts[1][0], acts[2][0]
            out = self.W[2][:, 0]
            for i in range(len(texts)):
                on1, g2 = z1[i] > 0, (z2[i] > 0) * out                       # gradient of the score, layer by layer
                g1 = on1 * (self.W[1] @ g2)
                c = np.array([sum((v * self.W[0][j] for j, v in M), np.zeros(len(g1), np.float32)) for M in owners[i]])
                f["ex"].append({"p": float(probs[i]), "e0": c * g1, "e1": h1[i][:, None] * self.W[1] * g2, "e2": h2[i] * out})
            frames.append(f)

    per_epoch = int(np.ceil(Xtr.shape[0] / 128))
    net = Recorder(hidden=(128, 32), dropout=0.5, epochs=8)
    net.wanted = snapshot_steps(per_epoch, 8)
    print(f"training on {len(tr)} messages, {per_epoch} steps per epoch")
    net.fit(Xtr, tr.label.values, Xva, va.label.values)
    test = report(te.label.values, net.predict_proba(Xte))
    print("test:", test)
    best = int(np.argmax([h["val_f1"] for h in net.history])) + 1
    if best == len(net.history):                             # the last step has no "next step" that would trigger a snapshot
        net.snap()

    # the neurons that matter most for the examples at the best epoch (there is no room for all 160)
    fin = next(f for f in frames if f["step"] == best * per_epoch)

    def top(score, n):                                       # score: examples x neurons; take turns so every example is represented
        order, chosen = np.argsort(-score, axis=1), []
        for r in range(score.shape[1]):
            for e in range(score.shape[0]):
                if order[e, r] not in chosen and len(chosen) < n:
                    chosen.append(order[e, r])
        return sorted(int(c) for c in chosen)
    i1 = top(np.array([np.abs(e["e1"]).sum(1) for e in fin["ex"]]), SHOW1)
    i2 = top(np.array([np.abs(e["e2"]) for e in fin["ex"]]), SHOW2)
    share = [float(np.mean([np.abs(e["e1"]).sum(1)[i1].sum() / np.abs(e["e1"]).sum() for e in fin["ex"]])),
             float(np.mean([np.abs(e["e2"])[i2].sum() / np.abs(e["e2"]).sum() for e in fin["ex"]]))]

    E = {"e0": np.zeros((len(frames), len(texts), N_WORDS, SHOW1), np.float32),
         "e1": np.zeros((len(frames), len(texts), SHOW1, SHOW2), np.float32),
         "e2": np.zeros((len(frames), len(texts), SHOW2), np.float32)}
    word_push = np.zeros((len(frames), len(texts), N_WORDS), np.float32)
    for a, f in enumerate(frames):
        for b, e in enumerate(f["ex"]):
            n = e["e0"].shape[0]
            E["e0"][a, b, :n], E["e1"][a, b], E["e2"][a, b] = e["e0"][:, i1], e["e1"][np.ix_(i1, i2)], e["e2"][i2]
            word_push[a, b, :n] = e["e0"].sum(1)             # over ALL 128 neurons
    E["w"] = word_push

    def pack(a):                                             # signed square root in one byte: small values stay visible
        s = np.percentile(np.abs(a), 99.7)
        q = np.clip(np.sign(a) * np.sqrt(np.abs(a) / s), -1, 1) * 127
        return base64.b64encode(np.round(q).astype(np.int8).tobytes()).decode()
    data = {"train": len(tr), "val": len(va), "perEpoch": per_epoch, "best": best, "check": N_CHECK, "show": [SHOW1, SHOW2], "nWords": N_WORDS,
            "share": share, "history": [{k: h[k] for k in ("epoch", "train_loss", "val_f1")} for h in net.history], "test": test,
            "inputs": int(Xtr.shape[1]), "params": int(sum(w.size for w in net.W) + sum(b.size for b in net.B)),
            "ex": [{"text": t, "label": y, "words": w} for (t, y), w in zip(EXAMPLES, words)],
            "frames": [{"s": f["step"], "acc": round(f["acc"], 4), "wrong": f["wrong"], "loss": round(f["loss"], 4),
                        "p": [round(e["p"], 4) for e in f["ex"]]} for f in frames],
            "packed": {k: pack(v) for k, v in E.items()}}
    REC.write_text(json.dumps(data))
    print(f"{len(frames)} snapshots, best epoch {best}, {REC.stat().st_size // 1024} KB; shown neurons carry {share} of the signal")


def page():
    html = TEMPLATE.read_text()
    assert html.count("/*DATA*/null") == 1
    PAGE.write_text(html.replace("/*DATA*/null", REC.read_text().replace("<", "\\u003c")))
    print("wrote", PAGE.relative_to(ROOT))


if __name__ == "__main__":
    if "--page" not in sys.argv:
        record()
    if TEMPLATE.exists():
        page()
