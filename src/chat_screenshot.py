"""
Chat-screenshot analysis (written by the team).

Input : OCR result from the sandbox VM  {"width", "height", "lines": [{text, box, bg}]}
Steps : 1. drop UI text (timestamps, dates, "last seen", "Write a message", avatar initials)
        2. decide for every line who wrote it:
           - layouts with bubbles on both sides  -> position (right = you)
           - one-column layouts (Telegram Desktop) -> bubble colour: Telegram tints YOUR
             bubbles (blue in dark theme, green in light theme); theirs are neutral
        3. merge lines into messages, read the contact name from the header
        4. score THEIR messages with our text model + conversation-level scam patterns
           (wrong-number opener, stranger from abroad, name mismatch, pivot to
           tourism/business/crypto, "my friend gave me your number", requests for codes...)

The chat patterns are hand-written rules; they complement the ML model, which only
sees single messages and can't notice e.g. that the account name and the name the
person introduces themselves with don't match.
"""
import re

TIME_RE = re.compile(r"^\s*(?:edited\s+)?\d{1,2}[:.]\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?\s*$")
TRAIL_TIME_RE = re.compile(r"\s+(?:edited\s+)?\d{1,2}[:.]\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?\s*$")
MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december|"
          "yanvar|fevral|mart|aprel|iyun|iyul|avgust|sentabr|oktabr|noyabr|dekabr|"
          "январ|феврал|март|апрел|ма[йя]|июн|июл|август|сентябр|октябр|ноябр|декабр")
DATE_RE = re.compile(rf"^\s*(?:today|yesterday|bugun|kecha|сегодня|вчера|\d{{1,2}}\s*(?:{MONTHS})\w*|(?:{MONTHS})\w*\s*\d{{1,2}})(?:,?\s*\d{{4}})?\s*$", re.I)
UI_RE = re.compile(r"^\s*(?:write a message|message|broadcast|xabar(?:\s+yozing)?|сообщение|написать сообщение|"
                   r"last seen.*|online|typing.*|был[аи]?\s+.*|в сети|oxirgi marta.*|onlayn|yozmoqda.*|"
                   r"\d+\s+(?:members|subscribers|a'zo|obunachi|участник\w*|подписчик\w*)|join|mute|unmute|"
                   r"unread messages|o'qilmagan xabarlar|непрочитанные сообщения)\s*\.*\s*$", re.I)
STATUS_RE = re.compile(r"^\s*(?:last seen|online|был|в сети|oxirgi marta|onlayn|bot$|typing|yozmoqda)", re.I)
INITIALS_RE = re.compile(r"^[A-ZА-ЯЁ]{1,3}$")


def _chroma(bg):
    return max(bg) - min(bg)


def parse_chat(ocr: dict) -> dict:
    W, H = ocr["width"], ocr["height"]
    lines = sorted(ocr["lines"], key=lambda l: (l["box"][1], l["box"][0]))

    # ---- header: the line just above "last seen / online" is the contact name
    contact = None
    for i, l in enumerate(lines):
        if STATUS_RE.match(l["text"]) and i > 0 and lines[i - 1]["box"][1] < H * 0.25:
            contact = lines[i - 1]["text"].strip()
            break
    header_bottom = 0
    if contact:
        header_bottom = max(l["box"][3] for l in lines if l["text"].strip() == contact or STATUS_RE.match(l["text"]))

    body, times = [], []
    for l in lines:
        t = l["text"].strip()
        x0, y0, x1, y1 = l["box"]
        if y1 <= header_bottom or not t:
            continue
        if TIME_RE.match(t):
            times.append(l)
            continue
        if DATE_RE.match(t) or UI_RE.match(t):
            continue
        if INITIALS_RE.match(t) and x1 < W * 0.12:          # avatar placeholder "LM" -> marks THEIR message
            continue
        body.append({**l, "text": TRAIL_TIME_RE.sub("", t)})

    # ---- who wrote each line?
    left = [b for b in body if b["box"][0] < W * 0.2 and b["box"][2] < W * 0.85]
    right = [b for b in body if b["box"][2] > W * 0.8 and b["box"][0] > W * 0.3]
    chromas = sorted({_chroma(b["bg"]) for b in body})
    method = "unknown"
    if left and right:
        method = "position"
        for b in body:
            b["side"] = "you" if b["box"][2] > W * 0.8 and b["box"][0] > W * 0.3 else "them"
    elif len(chromas) >= 2 and chromas[-1] - chromas[0] >= 20:
        method = "bubble colour"
        gaps = [(chromas[i + 1] - chromas[i], i) for i in range(len(chromas) - 1)]
        _, gi = max(gaps)
        cut = (chromas[gi] + chromas[gi + 1]) / 2
        for b in body:
            b["side"] = "you" if _chroma(b["bg"]) > cut else "them"
    else:
        for b in body:
            b["side"] = "them"          # can't tell: treat everything as the other person's text

    # ---- merge lines into messages; a timestamp on the same row closes a bubble
    msgs = []
    for b in body:
        x0, y0, x1, y1 = b["box"]
        lh = max(y1 - y0, 8)
        prev = msgs[-1] if msgs else None
        if prev and not prev["closed"] and prev["side"] == b["side"] and abs(prev["x0"] - x0) < 40 \
                and y0 - prev["y1"] < lh * 0.9:
            prev["text"] += " " + b["text"]
            prev["y1"] = y1
        else:
            msgs.append({"side": b["side"], "text": b["text"], "x0": x0, "y0": y0, "y1": y1, "closed": False})
        for t in times:
            ty = (t["box"][1] + t["box"][3]) / 2
            if y0 - 2 <= ty <= y1 + lh * 0.6:
                msgs[-1]["closed"] = True
    return {"contact": contact, "side_method": method,
            "messages": [{"side": m["side"], "text": m["text"]} for m in msgs]}


# ---------------------------------------------------------------------------
# Conversation-level scam patterns
# ---------------------------------------------------------------------------
WRONG_NUMBER = [re.compile(p) for p in (
    r"\b[Ss]iz\s+[A-ZА-Я][\w'ʻ’]+\s*(?:mi|misiz)\b", r"\b[A-Z][a-zʻ'’]+misiz\b\s*\?", r"\b[Bb]u\s+[A-Z][\w'ʻ’]+\s*mi\b",
    r"\b(?i:is this|are you|am i (?:talking|speaking) (?:to|with))\s+(?i:mr\.?\s|mrs\.?\s|ms\.?\s)?"
    r"(?!(?:Ok|Okay|Sure|Free|Busy|Home|Ready|There|Here|Fine|Alright)\b)[A-Z][a-z]+\s*\?",
    r"(?i)\b(?:вы|это)\s+[А-ЯЁ][а-яё]+\s*\?")]
DENIAL = re.compile(r"(?i)^\s*(?:no|nope|yo['ʻ’]?q|yoq|нет|wrong number|adash|noto['ʻ’]?g['ʻ’]?ri|men emas|не я)\b")
INTRO = re.compile(r"(?i:mening ismim|ismim|my name is|i am|i'm|меня зовут)\s+([A-ZА-ЯЁ][a-zа-яё]+)")
COUNTRIES = ("tayvan|taiwan|xitoy|china|hong ?kong|gonkong|singapur|singapore|malayziya|malaysia|amerika|america|usa|aqsh|"
             "kanada|canada|angliya|england|london|dubai|dubay|bae|uae|yaponiya|japan|koreya|korea|tailand|thailand|"
             "filippin|philippines|germaniya|germany|fransiya|france|avstraliya|australia|turkiya|turkey|vetnam|vietnam|"
             "тайван|китай|сингапур|малайзи|америк|канад|англи|дуба|япони|коре|таиланд|германи|франци|австрали|турци")
FOREIGN = re.compile(rf"(?i)(?:{COUNTRIES})\w*(?:dan|danman|liman|lik)?\b|(?i:\bfrom\s+(?:{COUNTRIES}))|(?i:\bиз\s+(?:{COUNTRIES}))")
PIVOT = re.compile(r"(?i)\b(?:turizm|tourism|travel|sayohat|biznes|business|investitsiya|invest\w*|kripto|crypto\w*|"
                   r"bitcoin|usdt|trading|treyding|forex|birja|exchange|aksiya|stock|daromad|income|profit|foyda|"
                   r"ish taklif|job offer|vakansiya|part[- ]time|инвест\w*|крипт\w*|бизнес|туризм|заработ\w*|доход\w*)")
FRIEND = re.compile(r"(?i)(?:do['ʻ’]?stim|tanishim|my friend|a friend|мой друг|подруга|знакомый).{0,60}"
                    r"(?:bog['ʻ’]?lan|contact|связ|yozgan|писал|gave me your|raqamingiz|your number|номер)")
MOVE_APP = re.compile(r"(?i)\b(?:whatsapp|wechat|line app|signal|viber|imo|instagram|ватсап|вотсап)\b")
SECRETS = re.compile(r"(?i)\b(?:kod\w*|code|parol\w*|password|karta\w*|card|cvv|sms|otp|код\w*|карт\w*|пароль)\b")
MONEY = re.compile(r"(?i)(?:pul\s+(?:o['ʻ’]?tkaz|yubor|tashla)|send (?:me )?money|transfer|переве\w+|скинь|qarz|loan|"
                   r"to['ʻ’]?lov qil|deposit|depozit)")


_TRANSLIT = str.maketrans({"а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "j", "з": "z", "и": "i",
                           "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
                           "у": "u", "ф": "f", "х": "x", "ц": "s", "ч": "ch", "ш": "sh", "щ": "sh", "ы": "i", "э": "e",
                           "ю": "yu", "я": "ya", "ь": "", "ъ": ""})


def _same_name(name: str, contact: str) -> bool:
    """'Анна' vs 'Anna', 'Linda' vs 'Linda Wu' -> same; 'Linda' vs 'Lawrence Mitchell' -> different."""
    n = name.lower().translate(_TRANSLIT)
    words = [w.translate(_TRANSLIT) for w in re.findall(r"\w+", contact.lower())]
    return any(w[:4] == n[:4] for w in words if len(w) >= 3)


def chat_findings(chat: dict) -> tuple[list[dict], str | None]:
    them = [m for m in chat["messages"] if m["side"] == "them"]
    you = [m for m in chat["messages"] if m["side"] == "you"]
    their_text = " ".join(m["text"] for m in them)
    out, kind = [], None

    def add(score, text):
        out.append({"score": score, "finding": text})

    opener = next((m for m in them[:2] if any(p.search(m["text"]) for p in WRONG_NUMBER)), None)
    if opener:
        add(3, f"starts by asking if you are someone else (\"{opener['text'][:60]}\") — the classic 'wrong number' opener")
        kind = "wrong-number"
        idx = chat["messages"].index(opener)
        if any(DENIAL.search(m["text"]) for m in chat["messages"][idx + 1:idx + 3] if m["side"] == "you") \
                and any(chat["messages"].index(m) > idx + 1 for m in them):
            add(1, "keeps talking after you said it's the wrong person")
    intro = INTRO.search(their_text)
    if intro and FOREIGN.search(their_text):
        add(2, f"a stranger introduces themselves ({intro.group(1)}) and says they are from abroad")
        kind = kind or "stranger"
    elif FOREIGN.search(their_text) and opener:
        add(2, "a stranger says they are from abroad")
    contact = (chat.get("contact") or "").lower()
    if intro and contact and len(contact) > 2 and not _same_name(intro.group(1), chat["contact"]):
        add(3, f"says their name is {intro.group(1)}, but the account is named \"{chat['contact']}\" — fake identity")
    if PIVOT.search(their_text):
        add(2, f"steers the chat towards {PIVOT.search(their_text).group(0).lower()} — the usual next step is an 'investment' or 'job' offer")
        if kind:
            kind = "investment"
    if FRIEND.search(their_text):
        add(2, "claims a friend gave them your contact — an excuse for messaging a stranger")
    if MOVE_APP.search(their_text):
        add(2, "wants to move the conversation to another app")
    if SECRETS.search(their_text):
        add(4, "asks about codes, passwords or card details — never share them")
    if MONEY.search(their_text):
        add(3, "talks about sending/transferring money")
    if not you and not them:
        return out, None
    return out, kind


SCAM_EXPLAIN = {
    "wrong-number": "This looks like a 'wrong number' scam. They pretend to write to the wrong person, then start a friendly chat. "
                    "Weeks later it turns into an 'investment', 'crypto' or 'business' offer and they ask you to send money.",
    "investment": "This looks like a 'pig butchering' (romance / investment) scam: a friendly stranger from abroad builds trust, "
                  "then invites you to a fake trading or tourism-business platform and takes your money.",
    "stranger": "A stranger is building contact with you. Be careful: don't share personal data, codes or money.",
}
