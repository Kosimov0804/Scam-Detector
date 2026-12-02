"""
Feature extraction written from scratch (numpy + scipy.sparse containers only).

* HashingTfidf   – word 1-2 grams + character 3-5 grams, hashed into 2**18
                   buckets with a STABLE hash (crc32 – Python's hash() changes
                   every run), sub-linear tf, idf fitted on the training split,
                   L2-normalised rows.
                   Char n-grams make the model robust to typos/obfuscation and
                   work for any language (English, Russian, Uzbek...).
* handcrafted()  – a few interpretable dense features (length, digit ratio,
                   number of "url" tokens, money / urgency words, ...)
"""
import math
import re
import zlib

import numpy as np
import scipy.sparse as sp


def _h(s: str) -> int:
    return zlib.crc32(s.encode("utf-8"))


class HashingTfidf:
    def __init__(self, n_features: int = 2**18, word_ngrams=(1, 2), char_ngrams=(3, 5),
                 use_words: bool = True, use_chars: bool = True, use_idf: bool = True):
        self.n_features = n_features
        self.word_ngrams = tuple(word_ngrams)
        self.char_ngrams = tuple(char_ngrams)
        self.use_words, self.use_chars, self.use_idf = use_words, use_chars, use_idf
        self.idf = None

    # -- tokenisation -------------------------------------------------------
    def _grams(self, text: str):
        toks = text.split()
        if self.use_words:
            lo, hi = self.word_ngrams
            for n in range(lo, hi + 1):
                for i in range(len(toks) - n + 1):
                    yield "w:" + " ".join(toks[i:i + n])
        if self.use_chars:
            lo, hi = self.char_ngrams
            for t in toks:
                t = f"<{t}>"
                for n in range(lo, hi + 1):
                    for i in range(len(t) - n + 1):
                        yield "c:" + t[i:i + n]

    def _counts(self, texts) -> sp.csr_matrix:
        indptr, indices, data = [0], [], []
        m = self.n_features
        for text in texts:
            row = {}
            for g in self._grams(text):
                h = _h(g)
                j = h % m
                sign = 1.0 if (h >> 31) & 1 == 0 else -1.0  # signed hashing reduces collision bias
                row[j] = row.get(j, 0.0) + sign
            indices.extend(row.keys())
            data.extend(row.values())
            indptr.append(len(indices))
        X = sp.csr_matrix((np.array(data, dtype=np.float32), np.array(indices, dtype=np.int64),
                           np.array(indptr, dtype=np.int64)), shape=(len(indptr) - 1, m))
        X.sum_duplicates()
        X.eliminate_zeros()  # +1/-1 hash collisions can cancel to exactly 0 -> log(0) = -inf
        return X

    def counts(self, texts) -> sp.csr_matrix:
        """Raw (unsigned) term counts – used by Naive Bayes."""
        X = self._counts(texts)
        X.data = np.abs(X.data)
        return X

    # -- tf-idf -------------------------------------------------------------
    def fit(self, texts):
        X = self._counts(texts)
        df = np.bincount(X.indices, minlength=self.n_features).astype(np.float32)
        n = X.shape[0]
        self.idf = (np.log((1 + n) / (1 + df)) + 1).astype(np.float32)
        return self

    def transform(self, texts) -> sp.csr_matrix:
        X = self._counts(texts)
        X.data = np.sign(X.data) * (1 + np.log(np.abs(X.data)))  # sub-linear tf
        if self.use_idf and self.idf is not None:
            X = X @ sp.diags(self.idf)
        X = X.tocsr()
        norms = np.sqrt(np.asarray(X.multiply(X).sum(axis=1)).ravel()) + 1e-12
        X = sp.diags(1 / norms) @ X
        return X.astype(np.float32).tocsr()

    def fit_transform(self, texts):
        return self.fit(texts).transform(texts)

    def state(self) -> dict:
        return dict(n_features=self.n_features, word_ngrams=self.word_ngrams, char_ngrams=self.char_ngrams,
                    use_words=self.use_words, use_chars=self.use_chars, use_idf=self.use_idf)


# ---------------------------------------------------------------------------
# Hand-crafted features (computed on CLEANED text so they mean the same thing
# for every data source – see textclean.py)
# ---------------------------------------------------------------------------
MONEY = set("free win won winner prize cash money bonus reward gift earn profit invest investment crypto bitcoin btc usdt "
            "loan credit income dollar dollars usd payment pay paid bank card $ rs sum pul yutuq bepul sovga sovgani yutdingiz "
            "yutib tabriklaymiz kompensatsiya kredit nasiya daromad foyda mukofot bonusi pulingiz "
            "выиграли подарок компенсация выплата кредит "
            "деньги бесплатно выигрыш приз бонус заработок доход крипта".split())
URGENT = set("urgent now today immediately hurry limited expire expires expired last final act claim verify "
             "confirm suspended blocked click call txt text reply srochno tezda срочно немедленно подтвердите "
             "zudlik shoshiling bloklandi bloklanadi diqqat oxirgi faqat bugun cheklangan блокирована".split())
ASK = set("password code otp pin login account verify phone number passport card cvv sms parol kod kodni "
          "raqamingizni telefon karta kartangiz pasport royxatdan tasdiqlang lichka lichkaga "
          "пароль код номер карта".split())
TELEGRAM = set("bot channel subscribe join dm admin telegram premium stars airdrop".split())
HANDCRAFTED_NAMES = ["log_len", "n_tokens_log", "digit_ratio", "n_url", "n_mention", "money_words",
                     "urgent_words", "ask_secret_words", "telegram_words", "long_number", "non_ascii_ratio"]


def handcrafted(texts) -> np.ndarray:
    out = np.zeros((len(texts), len(HANDCRAFTED_NAMES)), dtype=np.float32)
    for i, t in enumerate(texts):
        toks = t.split()
        n = max(len(toks), 1)
        out[i] = [
            math.log1p(len(t)),
            math.log1p(len(toks)),
            sum(c.isdigit() for c in t) / max(len(t), 1),
            toks.count("url"),
            toks.count("mention"),
            sum(w in MONEY for w in toks) / n * 10,
            sum(w in URGENT for w in toks) / n * 10,
            sum(w in ASK for w in toks) / n * 10,
            sum(w in TELEGRAM for w in toks) / n * 10,
            float(bool(re.search(r"\d{5,}", t))),
            sum(ord(c) > 127 for c in t) / max(len(t), 1),
        ]
    return out


class Standardizer:
    def fit(self, X):
        self.mu = X.mean(0)
        self.sd = X.std(0) + 1e-6
        return self

    def transform(self, X):
        return ((X - self.mu) / self.sd).astype(np.float32)


def hstack(sparse_X, dense_X, weight: float = 0.3) -> sp.csr_matrix:
    """Append (scaled) dense features to the sparse tf-idf matrix."""
    return sp.hstack([sparse_X, sp.csr_matrix(dense_X * weight)], format="csr", dtype=np.float32)
