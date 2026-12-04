"""
Classifiers implemented FROM SCRATCH with numpy (no sklearn / torch models).

  MajorityBaseline      – always predicts the most frequent class
  KeywordRuleBaseline   – hand-written rules (what a naive filter would do)
  MultinomialNB         – Naive Bayes with Laplace smoothing
  LogisticRegression    – mini-batch gradient descent + Adam + L2 + class weights
  MLP                   – 1..N hidden-layer neural network, ReLU, dropout,
                          hand-written back-propagation, "lazy" sparse Adam for
                          the huge first layer, early stopping on validation F1

All expose  fit(X, y, X_val=None, y_val=None)  and  predict_proba(X) -> P(spam).
"""
import json
import time

import numpy as np
import scipy.sparse as sp

from .metrics import f1_score


def sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


class MajorityBaseline:
    name = "majority"

    def fit(self, X, y, *a, **k):
        self.p = float(np.mean(y) > 0.5)
        return self

    def predict_proba(self, X):
        return np.full(X.shape[0], self.p, dtype=np.float32)


class KeywordRuleBaseline:
    """Flags a message if it contains >= 2 'spammy' keywords. Works on cleaned text."""
    name = "keyword_rules"
    WORDS = set("free win winner prize cash bonus claim urgent click call txt reply offer earn profit invest "
                "crypto bitcoin loan credit gift reward subscribe join dm url verify account".split())

    def fit(self, texts, y, *a, **k):
        return self

    def predict_proba(self, texts):
        return np.array([min(sum(w in self.WORDS for w in t.split()) / 2, 1.0) for t in texts], dtype=np.float32)


class MultinomialNB:
    name = "naive_bayes"

    def __init__(self, alpha: float = 0.1):
        self.alpha = alpha

    def fit(self, X, y, *a, **k):
        y = np.asarray(y)
        self.log_prior = np.log(np.array([np.mean(y == 0), np.mean(y == 1)]))
        fc = np.vstack([np.asarray(X[y == c].sum(axis=0)).ravel() for c in (0, 1)]) + self.alpha
        self.log_lik = np.log(fc / fc.sum(axis=1, keepdims=True)).astype(np.float32)
        return self

    def predict_proba(self, X):
        jll = X @ self.log_lik.T + self.log_prior  # (n, 2)
        return sigmoid(jll[:, 1] - jll[:, 0]).astype(np.float32)


class _Adam:
    def __init__(self, lr=1e-3, b1=0.9, b2=0.999, eps=1e-8):
        self.lr, self.b1, self.b2, self.eps = lr, b1, b2, eps
        self.m, self.v, self.t = {}, {}, {}

    def step(self, key, param, grad, rows=None):
        """rows != None -> lazy/sparse update of only those rows (first MLP layer)."""
        if key not in self.m:
            self.m[key], self.v[key] = np.zeros_like(param), np.zeros_like(param)
            self.t[key] = 0
        self.t[key] += 1
        t, m, v = self.t[key], self.m[key], self.v[key]
        if rows is None:
            m[:] = self.b1 * m + (1 - self.b1) * grad
            v[:] = self.b2 * v + (1 - self.b2) * grad * grad
            param -= self.lr * (m / (1 - self.b1 ** t)) / (np.sqrt(v / (1 - self.b2 ** t)) + self.eps)
        else:
            m[rows] = self.b1 * m[rows] + (1 - self.b1) * grad
            v[rows] = self.b2 * v[rows] + (1 - self.b2) * grad * grad
            param[rows] -= self.lr * (m[rows] / (1 - self.b1 ** t)) / (np.sqrt(v[rows] / (1 - self.b2 ** t)) + self.eps)


def _class_weights(y, balanced):
    if not balanced:
        return {0: 1.0, 1: 1.0}
    p = np.mean(y)
    return {0: 0.5 / (1 - p), 1: 0.5 / p}


def _batches(n, bs, rng):
    idx = rng.permutation(n)
    for i in range(0, n, bs):
        yield idx[i:i + bs]


class LogisticRegression:
    name = "logreg"

    def __init__(self, lr=0.01, l2=1e-6, epochs=8, batch_size=256, balanced=True, seed=0, verbose=True):
        self.lr, self.l2, self.epochs, self.bs = lr, l2, epochs, batch_size
        self.balanced, self.seed, self.verbose = balanced, seed, verbose
        self.history = []

    def fit(self, X, y, X_val=None, y_val=None):
        rng = np.random.default_rng(self.seed)
        y = np.asarray(y, dtype=np.float32)
        cw = _class_weights(y, self.balanced)
        self.w = np.zeros(X.shape[1], dtype=np.float32)
        self.b = np.zeros(1, dtype=np.float32)
        opt = _Adam(self.lr)
        best = (-1, None)
        for ep in range(self.epochs):
            t0, loss = time.time(), 0.0
            for bi in _batches(X.shape[0], self.bs, rng):
                Xb, yb = X[bi], y[bi]
                sw = np.where(yb == 1, cw[1], cw[0]).astype(np.float32)
                p = sigmoid(Xb @ self.w + self.b)
                loss += float(np.sum(sw * -(yb * np.log(p + 1e-9) + (1 - yb) * np.log(1 - p + 1e-9))))
                r = sw * (p - yb) / len(bi)                    # dLoss/dz
                gw = np.asarray(Xb.T @ r).ravel() + self.l2 * self.w
                opt.step("w", self.w, gw.astype(np.float32))
                opt.step("b", self.b, np.array([r.sum()], dtype=np.float32))
            rec = {"epoch": ep + 1, "train_loss": loss / X.shape[0], "sec": round(time.time() - t0, 1)}
            if X_val is not None:
                rec["val_f1"] = f1_score(y_val, self.predict_proba(X_val) >= 0.5)
                if rec["val_f1"] > best[0]:
                    best = (rec["val_f1"], (self.w.copy(), self.b.copy()))
            self.history.append(rec)
            if self.verbose:
                print("   ", rec)
        if best[1] is not None:
            self.w, self.b = best[1]
        return self

    def predict_proba(self, X):
        return sigmoid(X @ self.w + self.b).astype(np.float32)

    def top_features(self, k=20):
        order = np.argsort(self.w)
        return order[-k:][::-1], order[:k]


def _sparse_rows_matmul(X, W16):
    """X (sparse CSR, n x D) @ W16 (D x H, float16) without ever converting the whole W to float32:
    only the rows of the features present in X are gathered (a message uses a few hundred of 262 144)."""
    X = X.tocsr()
    out = np.zeros((X.shape[0], W16.shape[1]), dtype=np.float32)
    for i in range(X.shape[0]):
        a, b = X.indptr[i], X.indptr[i + 1]
        if a < b:
            out[i] = X.data[a:b].astype(np.float32) @ W16[X.indices[a:b]].astype(np.float32)
    return out


class MLP:
    name = "mlp"

    def __init__(self, hidden=(64,), lr=1e-3, l2=1e-6, dropout=0.3, epochs=8, batch_size=128,
                 balanced=True, patience=2, seed=0, verbose=True):
        self.hidden, self.lr, self.l2, self.dropout = tuple(hidden), lr, l2, dropout
        self.epochs, self.bs, self.balanced, self.patience = epochs, batch_size, balanced, patience
        self.seed, self.verbose = seed, verbose
        self.history = []

    def _init(self, d_in, rng):
        sizes = [d_in, *self.hidden, 1]
        self.W, self.B = [], []
        for a, b in zip(sizes[:-1], sizes[1:]):
            scale = np.sqrt(2.0 / (a if a < 10_000 else 300))  # He init; sparse input has ~300 non-zeros/row
            self.W.append((rng.standard_normal((a, b)) * scale).astype(np.float32))
            self.B.append(np.zeros(b, dtype=np.float32))

    def _forward(self, X, train=False, rng=None):
        acts, masks = [], []
        h = X
        for li in range(len(self.W) - 1):
            if li == 0 and self.W[0].dtype == np.float16 and sp.issparse(h):
                z = _sparse_rows_matmul(h, self.W[0]) + self.B[0]   # low-memory inference path
            else:
                z = (h @ self.W[li]) + self.B[li]
            a = np.maximum(z, 0)
            if train and self.dropout > 0:
                m = (rng.random(a.shape) > self.dropout).astype(np.float32) / (1 - self.dropout)
                a = a * m
            else:
                m = None
            acts.append((h, z))
            masks.append(m)
            h = a
        logit = (h @ self.W[-1]).ravel() + self.B[-1][0]
        acts.append((h, None))
        return sigmoid(logit), acts, masks

    def fit(self, X, y, X_val=None, y_val=None):
        rng = np.random.default_rng(self.seed)
        y = np.asarray(y, dtype=np.float32)
        cw = _class_weights(y, self.balanced)
        self._init(X.shape[1], rng)
        if sp.issparse(X):
            # hash buckets that never occur in training would keep random weights forever (they get no
            # gradient) and add noise for unseen n-grams at prediction time -> start them at 0
            self.W[0][np.bincount(X.indices, minlength=X.shape[1]) == 0] = 0
        opt = _Adam(self.lr)
        best, bad = (-1, None), 0
        for ep in range(self.epochs):
            t0, loss = time.time(), 0.0
            for bi in _batches(X.shape[0], self.bs, rng):
                Xb, yb = X[bi], y[bi]
                sw = np.where(yb == 1, cw[1], cw[0]).astype(np.float32)
                p, acts, masks = self._forward(Xb, train=True, rng=rng)
                loss += float(np.sum(sw * -(yb * np.log(p + 1e-9) + (1 - yb) * np.log(1 - p + 1e-9))))
                delta = (sw * (p - yb) / len(bi))[:, None].astype(np.float32)   # dL/dlogit
                # output layer
                h_last = acts[-1][0]
                grad_h = delta @ self.W[-1].T          # computed BEFORE the weights change
                opt.step("W%d" % (len(self.W) - 1), self.W[-1], h_last.T @ delta + self.l2 * self.W[-1])
                opt.step("B%d" % (len(self.W) - 1), self.B[-1], delta.sum(0))
                # hidden layers, back to front
                for li in range(len(self.W) - 2, -1, -1):
                    h_in, z = acts[li]
                    if masks[li] is not None:
                        grad_h = grad_h * masks[li]
                    grad_z = grad_h * (z > 0)
                    if li > 0:
                        grad_h = grad_z @ self.W[li].T
                        opt.step("W%d" % li, self.W[li], h_in.T @ grad_z + self.l2 * self.W[li])
                    else:  # first layer: sparse input -> update only the rows that were used
                        Xc = h_in.tocsc()
                        rows = np.unique(h_in.indices)
                        g = np.asarray((Xc[:, rows].T @ grad_z)) + self.l2 * self.W[0][rows]
                        opt.step("W0", self.W[0], g.astype(np.float32), rows=rows)
                    opt.step("B%d" % li, self.B[li], grad_z.sum(0))
            rec = {"epoch": ep + 1, "train_loss": loss / X.shape[0], "sec": round(time.time() - t0, 1)}
            if X_val is not None:
                rec["val_f1"] = f1_score(y_val, self.predict_proba(X_val) >= 0.5)
                if rec["val_f1"] > best[0]:
                    best, bad = (rec["val_f1"], ([w.copy() for w in self.W], [b.copy() for b in self.B])), 0
                else:
                    bad += 1
            self.history.append(rec)
            if self.verbose:
                print("   ", rec)
            if bad >= self.patience:
                if self.verbose:
                    print("    early stopping")
                break
        if best[1] is not None:
            self.W, self.B = best[1]
        return self

    def predict_proba(self, X):
        out = []
        for i in range(0, X.shape[0], 4096):
            out.append(self._forward(X[i:i + 4096])[0])
        return np.concatenate(out).astype(np.float32)


# ---------------------------------------------------------------------------
# Save / load (so the bot loads trained weights and never retrains)
# ---------------------------------------------------------------------------
def save_model(path, model, meta: dict):
    arrays = {}
    if isinstance(model, LogisticRegression):
        arrays = {"w": model.w, "b": model.b}
    elif isinstance(model, MLP):
        for i, (w, b) in enumerate(zip(model.W, model.B)):
            arrays[f"W{i}"], arrays[f"B{i}"] = w, b
    elif isinstance(model, MultinomialNB):
        arrays = {"log_lik": model.log_lik, "log_prior": model.log_prior}
    else:
        raise ValueError("cannot save " + type(model).__name__)
    meta = {**meta, "model_class": type(model).__name__}
    # big first-layer matrices are stored as float16 (half the size, no measurable accuracy change)
    arrays = {k: (v.astype(np.float16) if v.ndim == 2 and v.size > 1_000_000 else v) for k, v in arrays.items()}
    np.savez_compressed(path, __meta__=np.array(json.dumps(meta)), **arrays)


def load_model(path):
    z = np.load(path, allow_pickle=False)
    meta = json.loads(str(z["__meta__"]))
    cls = meta["model_class"]
    if cls == "LogisticRegression":
        m = LogisticRegression()
        m.w, m.b = z["w"], z["b"]
    elif cls == "MLP":
        m = MLP()
        n = len([k for k in z.files if k.startswith("W")])
        # the big first layer stays float16 in memory (half the RAM); _forward gathers only the rows a message uses
        ws = [z[f"W{i}"] for i in range(n)]                  # each array decompressed exactly once
        m.W = [w if (i == 0 and w.dtype == np.float16) else w.astype(np.float32) for i, w in enumerate(ws)]
        m.B = [z[f"B{i}"] for i in range(n)]
    elif cls == "MultinomialNB":
        m = MultinomialNB()
        m.log_lik, m.log_prior = z["log_lik"].astype(np.float32), z["log_prior"]
    else:
        raise ValueError(cls)
    return m, meta, z
