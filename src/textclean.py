"""
Text normalisation shared by TRAINING and the TELEGRAM BOT.

Why this matters (put this in the report):
  The public Telegram dataset is already lower-cased, punctuation-stripped and
  has links replaced by the word "url". The SMS dataset is raw. If we fed them
  to the model as-is, the model would learn "has capital letters => SMS
  dataset" instead of "spam vs ham". So EVERY message (training data, our
  collected data and live bot input) goes through exactly the same function.

Steps
  1. Unicode NFKC           "𝐅𝐑𝐄𝐄 𝐁𝐎𝐍𝐔𝐒" -> "FREE BONUS" (spammers use fancy fonts
                             to dodge keyword filters)
  2. remove zero-width / control characters (another filter-evasion trick)
  3. lower-case
  4. links -> " url ", e-mails -> " email ", @username -> " mention "
     (same convention as the Telegram dataset)
  5. leet-speak de-obfuscation inside words: "fr33" -> "free", "m0ney" -> "money"
  6. drop punctuation, keep letters/digits of ANY script (Latin, Cyrillic, ...)
  7. collapse whitespace
  (6b) apostrophes inside words are removed: Uzbek writes o'/g' as o', o‘, oʻ, o’ or
       leaves them out ("royxatdan"), so "ro'yxatdan" and "royxatdan" become one word

  Anonymised datasets use tags such as <URL>, <PHONE>, <HANDLE>. They are mapped
  to the SAME tokens real links / phone numbers / usernames get ("url", "phone",
  "mention"); otherwise "contains <PHONE>" would itself become a spam signal.
  Real phone numbers (+998 90 123 45 67, 08719839835 ...) also become "phone".
"""
import re
import unicodedata

URL_RE = re.compile(
    r"(?:(?:https?|ftp)://|www\.)\S+"                       # explicit links
    r"|\b(?:t\.me|telegram\.me|bit\.ly|tinyurl\.com|goo\.gl|wa\.me)/\S+"  # bare short links
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|ru|uz|xyz|top|info|io|me|app|site|online|click|link|shop)\b(?:/\S*)?",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
MENTION_RE = re.compile(r"(?<!\w)@[A-Za-z][A-Za-z0-9_]{2,}")
INWORD_SYMBOL_RE = re.compile(r"(?<=[a-z])[@$](?=[a-z])")  # "f@mily" -> "family", "ca$h" -> "cash"
ZERO_WIDTH_RE = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
LEET_WORD_RE = re.compile(r"\b(?=\w*[a-z])(?=\w*[013457])[a-z013457]{3,}\b")
NON_WORD_RE = re.compile(r"[^\w\s]|_", re.UNICODE)
SPACE_RE = re.compile(r"\s+")
APOSTROPHE_RE = re.compile(r"(?<=\w)['ʻʼ’‘`´](?=\w)")   # Uzbek o' g' and the tutuq belgisi are written 6 different ways
PLACEHOLDERS = [(re.compile(r"<\s*(?:url|link)\s*>", re.I), " url "), (re.compile(r"<\s*email\s*>", re.I), " email "),
                (re.compile(r"<\s*(?:handle|user(?:name)?|mention)\s*>", re.I), " mention "),
                (re.compile(r"<\s*phone(?:_?number)?\s*>", re.I), " phone "),
                (re.compile(r"<[A-Z][A-Z0-9_]{1,40}>"), " ")]          # any other anonymisation tag: drop
PHONE_RE = re.compile(
    r"(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{2,3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?!\d)"   # +998 90 123 45 67
    r"|(?<![\w+])\(?0\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"                            # 0871 983 9835
    r"|(?<![\w+])\d{9,13}(?!\d)")                                                                 # 08719839835


def normalize_unicode(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH_RE.sub("", text)
    return "".join(ch if unicodedata.category(ch)[0] != "C" or ch in "\n\t" else " " for ch in text)


def _deleet(m: re.Match) -> str:
    w = m.group(0)
    # only de-obfuscate words that are mostly letters ("fr33" yes, "2024" / "b2b" no)
    letters = sum(c.isalpha() for c in w)
    return w.translate(LEET) if letters >= len(w) / 2 else w


def clean_text(text) -> str:
    if text is None:
        return ""
    text = normalize_unicode(str(text))
    for rx, tok in PLACEHOLDERS:          # before lower(): the catch-all tag pattern needs CAPITALS
        text = rx.sub(tok, text)
    text = PHONE_RE.sub(" phone ", text)
    text = text.lower()
    text = EMAIL_RE.sub(" email ", text)
    text = URL_RE.sub(" url ", text)
    text = MENTION_RE.sub(" mention ", text)
    text = INWORD_SYMBOL_RE.sub(lambda m: m.group(0).translate(LEET), text)
    text = LEET_WORD_RE.sub(_deleet, text)
    text = APOSTROPHE_RE.sub("", text)
    text = NON_WORD_RE.sub(" ", text)
    return SPACE_RE.sub(" ", text).strip()


# ---------------------------------------------------------------------------
# Extraction helpers used by the bot (on the RAW message, before cleaning)
# ---------------------------------------------------------------------------
RAW_URL_RE = re.compile(
    r"(?:(?:https?|ftp)://|www\.)[^\s<>\"']+"
    r"|\b(?:t\.me|telegram\.me|telegram\.dog)/[^\s<>\"']+",
    re.IGNORECASE,
)
BOT_MENTION_RE = re.compile(r"(?<!\w)@([A-Za-z0-9_]{3,}bot)\b", re.IGNORECASE)
RISKY_EXT_RE = re.compile(r"\b[\w\-]+\.(apk|xapk|apks|exe|msi|scr|bat|cmd|ps1|vbs|js|jar|dmg|pkg|iso|lnk)\b", re.IGNORECASE)


def extract_urls(raw: str) -> list[str]:
    urls = []
    for u in RAW_URL_RE.findall(normalize_unicode(raw or "")):
        u = u.rstrip(").,!?;:»”'\"")
        if not u.lower().startswith(("http://", "https://", "ftp://")):
            u = "https://" + u
        if u not in urls:
            urls.append(u)
    return urls


def extract_bot_mentions(raw: str) -> list[str]:
    return sorted(set(m.lower() for m in BOT_MENTION_RE.findall(normalize_unicode(raw or ""))))


def extract_risky_files(raw: str) -> list[str]:
    return sorted(set(m.group(0) for m in RISKY_EXT_RE.finditer(normalize_unicode(raw or ""))))


if __name__ == "__main__":
    for s in [
        "🎁 𝐅𝐑𝐄𝐄 $500 BONUS!!! Download https://bit.ly/x9 now → Bonus.apk",
        "Hi @alex_99, ppl say fr33 m0ney at t.me/EasyCashBot?start=123",
        "meeting at 10:30, room 2024, b2b call",
    ]:
        print(repr(s), "\n  ->", repr(clean_text(s)), extract_urls(s), extract_bot_mentions(s), extract_risky_files(s))
