"""Evaluation metrics written from scratch."""
import numpy as np


def confusion(y_true, y_pred):
    y_true, y_pred = np.asarray(y_true).astype(int), np.asarray(y_pred).astype(int)
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    return tp, tn, fp, fn


def f1_score(y_true, y_pred):
    tp, tn, fp, fn = confusion(y_true, y_pred)
    return 2 * tp / max(2 * tp + fp + fn, 1)


def roc_auc(y_true, scores):
    """AUC = probability that a random positive is scored above a random negative (rank formula, ties averaged)."""
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores))
    s = scores[order]
    i = 0
    while i < len(s):  # average ranks of ties
        j = i
        while j + 1 < len(s) and s[j + 1] == s[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        i = j + 1
    n_pos, n_neg = y_true.sum(), len(y_true) - y_true.sum()
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    return float((ranks[y_true == 1].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def report(y_true, scores, threshold=0.5):
    y_pred = np.asarray(scores) >= threshold
    tp, tn, fp, fn = confusion(y_true, y_pred)
    n = tp + tn + fp + fn
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {
        "accuracy": round((tp + tn) / max(n, 1), 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(2 * prec * rec / max(prec + rec, 1e-12), 4),
        "roc_auc": round(roc_auc(y_true, scores), 4),
        "fpr": round(fp / max(fp + tn, 1), 4),   # false-alarm rate: ham wrongly flagged
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
    }


def best_threshold(y_true, scores, min_precision=None):
    """Pick the decision threshold on the VALIDATION set (never on test)."""
    best_t, best_f = 0.5, -1
    for t in np.linspace(0.05, 0.95, 91):
        r = report(y_true, scores, t)
        if min_precision and r["precision"] < min_precision:
            continue
        if r["f1"] > best_f:
            best_t, best_f = float(t), r["f1"]
    return round(best_t, 2)


def threshold_for_fpr(y_true, scores, max_fpr=0.01):
    """Lowest threshold whose false-alarm rate on VALIDATION is <= max_fpr (catch as much spam as
    possible while flagging at most 1% of normal messages — the usual operating point of spam filters)."""
    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores)
    ham = np.sort(s[y == 0])
    if len(ham) == 0:
        return 0.5
    k = int(np.floor(len(ham) * (1 - max_fpr)))
    t = float(ham[min(k, len(ham) - 1)]) + 1e-6
    return round(min(max(t, 0.05), 0.99), 4)
