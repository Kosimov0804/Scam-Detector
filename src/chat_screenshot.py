"""
Chat-screenshot analysis (written by the team).

Input : OCR result from the sandbox VM  {"width", "height", "lines": [{text, box, bg, fg, score}]}

1. HEADER   the line above "last seen / online / N members" is the chat name;
            "N members / subscribers" means a GROUP or channel.
2. BUBBLES  timestamps sit inside message bubbles, so the background colours behind
            timestamps are the bubble colours. Only lines on a bubble colour are
            message text. This drops headers, pinned bars, date chips, avatars,
            quoted replies (they have their own tinted box) and text inside photos.
3. NAMES    in groups the sender's name is the first line of a bubble, written in
            a COLOURED font (message text is white/black) -> stored as the sender.
4. SIDES    read-receipt ticks (✓/✓✓ right of the time) appear ONLY on your own messages
            -> strongest signal. Otherwise: bubbles on both sides -> position (right = you);
            one-column layouts -> the tinted bubble colour (blue/green) is yours.
            Saved Messages = all yours. YOUR messages are never scored as scam.
5. ANALYSIS (analyze_chat) — private chats: conversation patterns (wrong-number
            opener, fake identity...) + our text model; GROUPS: every message is
            scored on its own (a group is many people, merging them is wrong), and
            DM-only patterns are switched off.
"""
import re

TICKS_TXT = r"(?:\s*[✓✔√/\\vVW]{1,3})"     # read-receipt ticks that OCR sometimes reads as characters
TIME_RE = re.compile(r"^\s*(?:edited\s+|изменено\s+|tahrirlangan\s+)?(?:[\d.,]+[KkMm]?\s*)?\d{1,2}[:.]\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?" + TICKS_TXT + r"?\s*$")
TICKS_END_RE = re.compile(r"\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?" + TICKS_TXT + r"\s*$")
PURE_TIME_RE = re.compile(r"^\s*\d{1,2}[:.]\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?\s*$")
LOOKALIKE = str.maketrans("АВСЕНКМОРТХаеорсухМ", "ABCEHKMOPTXaeopcyxM")   # Cyrillic letters OCR returns for Latin ones
TRAIL_TIME_RE = re.compile(r"\s+(?:edited\s+)?(?:\d+\s+)?\d{1,2}[:.]\d{2}(?:\s?[AaPp]\.?[Mm]\.?)?\s*$")
MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december|"
          "yanvar|fevral|mart|aprel|iyun|iyul|avgust|sentabr|oktabr|noyabr|dekabr|"
          "январ|феврал|март|апрел|ма[йя]|июн|июл|август|сентябр|октябр|ноябр|декабр")
DATE_RE = re.compile(rf"^\s*(?:today|yesterday|bugun|kecha|сегодня|вчера|\d{{1,2}}\s*(?:{MONTHS})\w*|(?:{MONTHS})\w*\s*\d{{1,2}})(?:,?\s*\d{{4}})?\s*$", re.I)
UI_RE = re.compile(r"^\s*(?:.{0,3}translate to \w+|write a message\W*|message|broadcast|xabar(?:\s+yozing)?|сообщение|написать сообщение|"
                   r"pinned message.*|закреп\w* сообщение.*|biriktirilgan xabar.*|reply|ответить|javob berish|"
                   r"forwarded from.*|переслано от.*|uzatildi.*|deleted account|удалённый аккаунт|o['ʻ’]?chirilgan akkaunt|"
                   r"last seen.*|online|typing.*|был[аи]?\s+.*|в сети|oxirgi marta.*|onlayn|yozmoqda.*|"
                   r"[\d,. ]+\s*(?:members|subscribers|a['ʻ’]?zo|obunachi|участник\w*|подписчик\w*)|join|mute|unmute|"
                   r"unread messages|o['ʻ’]?qilmagan xabarlar|непрочитанные сообщения|photo|video|фото|видео|rasm|"
                   r"subscribe|подписаться|obuna bo['ʻ’]?lish)\s*$", re.I)
COUNT_RE = re.compile(r"^\s*[\d.,]+\s*(?:[KkMm]|MB|KB|GB|МБ|КБ)?\s*$")            # reaction/reply/view counts, file sizes
SIZE_TAIL_RE = re.compile(r"\s+[\d.,]+\s*(?:MB|KB|GB|МБ|КБ)\s*$")
STATUS_RE = re.compile(r"^\s*(?:last seen|online|был|в сети|oxirgi marta|onlayn|bot$|typing|yozmoqda|"
                       r"[\d,. ]+\s*(?:members|subscribers|a['ʻ’]?zo|obunachi|участник|подписчик))", re.I)
GROUP_STATUS_RE = re.compile(r"(?:members|subscribers|a['ʻ’]?zo|obunachi|участник|подписчик)", re.I)
NAME_TEXT_RE = re.compile(r"^[^\W\d][\w .'ʻ’\-]{0,38}[\w)\]]?\W{0,3}$")


def _chroma(c):
    return max(c) - min(c)


def _near(a, b, tol=7):
    return max(abs(x - y) for x, y in zip(a, b)) <= tol


def _valid_time(text: str) -> bool:
    """'9:47 PM' yes; '19:47 PM' no — that is a reply counter '1' glued to the time (wider box, but no ticks)."""
    m = re.match(r"^\s*(\d{1,2})[:.](\d{2})\s?([AaPp]\.?[Mm]\.?)?\s*$", text)
    if not m:
        return False
    h, mi, ampm = int(m.group(1)), int(m.group(2)), m.group(3)
    return mi < 60 and (1 <= h <= 12 if ampm else h <= 23) and not (len(m.group(1)) == 2 and m.group(1)[0] == "0" and ampm)


def _ticked_times(times: list[dict]) -> set[int]:
    """Indexes of timestamp lines that carry read-receipt ticks (=> the bubble is YOURS)."""
    out = set()
    widths = []
    for t in times:
        n = len(t["text"].replace(" ", "")) or 1
        widths.append((t["box"][2] - t["box"][0]) / n / max(t["box"][3] - t["box"][1], 1))
    base = min(widths) if len(widths) >= 2 else 0.45
    for i, t in enumerate(times):
        if t.get("tail_ink", 0) >= 0.03 or TICKS_END_RE.search(t["text"]):   # tick glyph right after the time
            out.add(i)
        elif _valid_time(t["text"]) and (widths[i] >= max(base * 1.3, 0.58) or widths[i] >= 0.62):
            # OCR box swallowed the ticks: wider than other times, or wider than any tick-less time measured (<= 0.57)
            out.add(i)
    return out


def parse_chat(ocr: dict) -> dict:
    ocr = drop_manage_bar(ocr)
    W, H = ocr["width"], ocr["height"]
    lines = sorted(ocr["lines"], key=lambda l: (l["box"][1], l["box"][0]))

    # ---- 1. header
    contact, chat_type, header_bottom = None, "dm", 0
    for i, l in enumerate(lines):
        if l["box"][1] > H * 0.25:
            break
        if STATUS_RE.match(l["text"]):
            above = [m for m in lines[:i] if m["box"][3] <= l["box"][1] + 4 and len(m["text"].strip()) > 1
                     and l["box"][1] - m["box"][3] < (l["box"][3] - l["box"][1]) * 2]
            if above:   # the name sits right above the status, roughly at the same x (not the back arrow)
                contact = min(above, key=lambda m: abs(m["box"][0] - l["box"][0]) + (l["box"][1] - m["box"][3]))["text"].strip()
            header_bottom = l["box"][3]
            if GROUP_STATUS_RE.search(l["text"]):
                chat_type = "group"
            break
    if contact and contact.translate(LOOKALIKE).lower() in ("me", "saved messages", "избранное", "saqlangan xabarlar"):
        chat_type = "saved"

    # pinned-message bar under the header: its title line + the preview line below it
    for l in lines:
        if re.match(r"(?i)\s*(pinned message|закреп|biriktirilgan)", l["text"]) and l["box"][1] < H * 0.3:
            header_bottom = max(header_bottom, l["box"][3])
            below = [m for m in lines if 0 <= m["box"][1] - l["box"][3] < (l["box"][3] - l["box"][1]) * 1.5]
            if below:
                header_bottom = max(header_bottom, max(m["box"][3] for m in below))

    # ---- 2. bubble colours = backgrounds behind timestamps
    body_lines = [l for l in lines if l["box"][1] > header_bottom and l["text"].strip()]
    times = [l for l in body_lines if TIME_RE.match(l["text"].strip())]
    ticked = _ticked_times(times)
    cand = [l for l in body_lines if not TIME_RE.match(l["text"].strip())]
    refs = []
    for t in times:
        if any(_near(t["bg"], c["bg"]) for c in cand) and not any(_near(t["bg"], r) for r in refs):
            refs.append(t["bg"])

    body = []
    last_bg, last_y = None, -10**9
    fwd_until = -1
    for l in cand:
        t = l["text"].strip()
        if re.match(r"(?i)\s*(forwarded from|переслано от|uzatildi)", t):
            fwd_until = l["box"][3] + (l["box"][3] - l["box"][1]) * 1.6   # the channel/person name below it
            continue
        if l["box"][1] <= fwd_until and len(t.split()) <= 4:
            continue
        if DATE_RE.match(t) or UI_RE.match(t) or COUNT_RE.match(t):
            continue
        on_bubble = any(_near(l["bg"], r, 12) for r in refs) or (
            last_bg is not None and _near(l["bg"], last_bg, 6) and l["box"][1] - last_y < (l["box"][3] - l["box"][1]) * 1.6)
        if refs and not on_bubble:        # (chain rule: gradient bubbles change colour slowly from line to line)
            continue                      # not on a message bubble: header bar, quote, avatar, photo, chip
        if not refs and len(t) <= 3 and t.isupper():
            continue                      # avatar initials when we have no colour information
        if l.get("score", 1) < 0.6:
            continue
        body.append({**l, "text": SIZE_TAIL_RE.sub("", TRAIL_TIME_RE.sub("", t))})
        last_bg, last_y = l["bg"], l["box"][3]

    # ---- 3. sender names (coloured short line at the top of a bubble)
    def is_name(b):
        t = b["text"]
        return ("fg" in b and _chroma(b["fg"]) >= 45 and not re.search(r"https?://|www\.|\.\w{2,}/|@", t)
                and NAME_TEXT_RE.match(t) and len(t.split()) <= 5)

    # ---- 4. sides
    left = [b for b in body if b["box"][0] < W * 0.2 and b["box"][2] < W * 0.8]
    right = [b for b in body if b["box"][2] > W * 0.8 and b["box"][0] > W * 0.3]
    if left and right:
        method = "position"
        for b in body:
            b["side"] = "you" if b["box"][2] > W * 0.8 and b["box"][0] > W * 0.3 else "them"
    elif len(refs) >= 2 and max(_chroma(r) for r in refs) - min(_chroma(r) for r in refs) >= 15:
        method = "bubble colour"
        mine = max(refs, key=_chroma)
        for b in body:
            b["side"] = "you" if _near(b["bg"], mine) else "them"
    else:
        method = "unknown" if chat_type == "dm" else "group"
        for b in body:
            b["side"] = "them"

    # ---- 5. merge lines into messages
    msgs, senders = [], set()
    for b in body:
        x0, y0, x1, y1 = b["box"]
        lh = max(y1 - y0, 8)
        prev = msgs[-1] if msgs else None
        if prev and prev.get("pending_sender") and abs((prev["y0"] + prev["y1"]) / 2 - (y0 + y1) / 2) < lh * 0.6 \
                and x0 > prev["x1"]:
            continue                      # role label on the same row as a sender name ("Tutor", "Head of SA")
        if is_name(b) and b["side"] == "them":
            msgs.append({"side": "them", "sender": b["text"].strip(), "text": "", "x0": x0, "x1": x1, "y0": y0,
                         "y1": y1, "closed": False, "pending_sender": True})
            senders.add(b["text"].strip())
            continue
        same_bubble = (prev and not prev["closed"] and prev["side"] == b["side"]
                       and (abs(prev["x0"] - x0) < 40 or prev["pending_sender"])
                       and y0 - prev["y1"] < lh * (2.2 if prev["pending_sender"] else 1.0))
        if same_bubble:
            prev["text"] = (prev["text"] + " " + b["text"]).strip()
            prev["y1"] = y1
            prev["pending_sender"] = False
        else:
            msgs.append({"side": b["side"], "sender": None, "text": b["text"], "x0": x0, "x1": x1, "y0": y0,
                         "y1": y1, "closed": False, "pending_sender": False})
        for ti, t in enumerate(times):
            ty = (t["box"][1] + t["box"][3]) / 2
            if y0 - 2 <= ty <= y1 + lh * 0.6:
                msgs[-1]["closed"] = True
                msgs[-1]["ticks"] = ti in ticked
    msgs = [m for m in msgs if m["text"].strip()]
    for ti, t in enumerate(times):
        ty = (t["box"][1] + t["box"][3]) / 2
        above = [m for m in msgs if m["y0"] <= ty and ty - m["y1"] < H * 0.2]
        if above:
            m = max(above, key=lambda m: m["y0"])
            m["ticks"] = m.get("ticks", False) or ti in ticked
    for a, b in zip(msgs[::-1][1:], msgs[::-1]):   # paragraphs of one bubble without their own time
        if "ticks" not in a and "ticks" in b and abs(a["x0"] - b["x0"]) < 40 and b["y0"] - a["y1"] < (a["y1"] - a["y0"]) * 2.5 + 60:
            a["ticks"] = b["ticks"]
    if ticked:                            # ticks are the most reliable sign of who wrote what
        method = "read ticks"
        for m in msgs:
            if "ticks" in m:              # message has a visible time: ticks -> yours, none -> theirs
                m["side"] = "you" if m["ticks"] else "them"
    if chat_type == "saved":
        method = "saved messages"
        for m in msgs:
            m["side"] = "you"
    if chat_type == "dm" and len(senders) >= 2:
        chat_type = "group"
    return {"contact": contact, "chat_type": chat_type, "side_method": method, "senders": sorted(senders),
            "messages": [{"side": m["side"], "sender": m["sender"], "text": m["text"]} for m in msgs]}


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


# ---------------------------------------------------------------------------
# Verdict for a whole screenshot
# ---------------------------------------------------------------------------
MSG_FLAG = 0.90          # a single OCR'd message must be very clearly spam to count (OCR noise, short texts)


# text of this bot's own reports (a screenshot of a previous answer must not be judged again)
REPORT_RE = re.compile(r"(?i)(red flags:|sandbox vm opened|sandbox verdict|what i read|ai spam score|risk score|"
                       r"likely scam|stop replying|no scam signs|scam bots steal|these are your own messages|"
                       r"phishing score|checked: file name|analysed in: virtual machine|"
                       # the Uzbek replies (src/uz.py); A = any apostrophe
                       r"firibgarlik belgilari\b|firibgarlikka oA?xshaydi|notanish odamlar bilan baribir ehtiyot|"
                       r"javob yozishni toA?xtating|shubhali suhbat\W+ehtiyot|xavfli\W+bu firibgarlik|ehtiyot boA?ling\W+shubhali|"
                       r"soxta chek!|rasmning oA?zi pul tushganini|skrinshotni oA?qiyapman|xavfsiz muhitda ochib koA?rildi)"
                       .replace("A?", "['`´ʻʼ‘’]?"))

# Telegram shows this bar above EVERY chat the bot protects: "<bot name>  /  bot manages this chat  [Stop]"
MANAGE_RE = re.compile(r"(?i)^\W*(?:bot manages this chat|бот управляет этим чатом|bot (?:bu|ushbu) chatni boshqar\w+)\W*$")


def drop_manage_bar(ocr: dict) -> dict:
    """Remove Telegram's "bot manages this chat" bar: it is not a message (our own bot's name looks like spam to the model)."""
    bar = next((l["box"] for l in ocr["lines"] if MANAGE_RE.match(l["text"])), None)
    if not bar:
        return ocr
    h = bar[3] - bar[1]
    return {**ocr, "lines": [l for l in ocr["lines"] if not (bar[1] - 1.6 * h <= (l["box"][1] + l["box"][3]) / 2 <= bar[3])]}


def is_bot_chat_header(ocr: dict, names: set[str]) -> bool:
    """The chat header shows our bot's name with "bot" / "App" under it (the "manages this chat" bar does not count)."""
    ls = drop_manage_bar(ocr)["lines"]
    for l in ls:
        if l["text"].translate(LOOKALIKE).lower().strip() in names:
            x1, _, x2, y2 = l["box"]
            h = l["box"][3] - l["box"][1]
            if any(re.match(r"(?i)^\W*(?:app|bot|бот|ilova)\W*$", o["text"]) and abs(o["box"][0] - x1) < h
                   and 0 <= (o["box"][1] + o["box"][3]) / 2 - y2 < 1.2 * h for o in ls):
                return True
    return False


def is_bot_report(text: str) -> bool:
    return bool(REPORT_RE.search(text))


def analyze_chat(chat: dict, predictor) -> dict:
    """Combine conversation patterns (private chats only) with per-message model scores."""
    findings, kind = ([], None)
    if chat["chat_type"] == "dm":
        findings, kind = chat_findings(chat)

    flagged, max_p = [], 0.0
    for m in chat["messages"]:
        if m["side"] != "them" or is_bot_report(m["text"]):
            continue
        r = predictor.analyze_text(m["text"])
        p = r["spam_prob"] if len(m["text"].split()) >= 3 else 0.0
        max_p = max(max_p, p)
        who = f"{m['sender']}: " if m.get("sender") else ""
        if p >= max(MSG_FLAG, predictor.text_thr):
            flagged.append(m)
            findings.append({"score": 3, "finding": f"message looks like spam/scam ({p:.0%}): \"{who}{m['text'][:70]}\""})
        for reason in r["reasons"]:
            if reason.startswith(("link", "mentions installable", "asks you to open a bot")):
                findings.append({"score": 3, "finding": f"{who}{reason}"})
    # in a group, one weird message is not a "scam chat": cap the influence of model-only flags
    if chat["chat_type"] != "dm":
        model_only = [f for f in findings if f["finding"].startswith("message looks like")]
        for f in model_only[2:]:
            f["score"] = 0
    uniq, seen = [], set()
    for f in findings:                    # the same red flag from several messages counts once
        key = re.sub(r"^[^:]{1,40}: (?=(link|mentions|asks))", "", f["finding"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    findings = uniq
    score = sum(f["score"] for f in findings)
    verdict = "DANGEROUS" if score >= 6 else "SUSPICIOUS" if score >= 3 else "SAFE"
    return {"chat": chat, "findings": sorted([f for f in findings if f["score"]], key=lambda f: -f["score"]),
            "kind": kind, "score": score, "verdict": verdict, "spam_prob": max_p}


# ---------------------------------------------------------------------------
# Links inside screenshots
# ---------------------------------------------------------------------------
_URL_START = re.compile(r"(?i)(?:https?://|www\.|t\.me/)\S+")
_URL_CONT = re.compile(r"^[\w\-./?=&%#~+:]+$")
OCR_CONFUSIONS = [("0", "o"), ("1", "l"), ("rn", "m"), ("vv", "w"), ("5", "s")]


def join_split_urls(text: str) -> str:
    """A long link wraps over several lines in a bubble; OCR returns the pieces separated by spaces.
    Glue following pieces that look like URL continuation (contain / ? = & or mixed letters+digits)."""
    toks = text.split(" ")
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if _URL_START.match(t):
            while i + 1 < len(toks) and _URL_CONT.match(toks[i + 1]) and (
                    re.search(r"[/?=&%]", toks[i + 1]) or (re.search(r"\d", toks[i + 1]) and re.search(r"[A-Za-z]", toks[i + 1]))
                    or t.endswith(("-", "/", "=", "&", "?"))):
                t += toks[i + 1]
                i += 1
        out.append(t)
        i += 1
    return " ".join(out)


def ocr_fixed_url(url: str, popular: dict) -> str | None:
    """If the link's host looks like an OCR misreading of a popular domain (g00gle -> google),
    return the corrected link; the caller only uses it when the literal domain does NOT exist."""
    m = re.match(r"(?i)(https?://)?([^/\s]+)(.*)", url)
    if not m:
        return None
    scheme, host, rest = m.group(1) or "https://", m.group(2).lower(), m.group(3)
    for a, b in OCR_CONFUSIONS:
        if a in host:
            cand = host.replace(a, b)
            parts = cand.split(".")
            reg = ".".join(parts[-2:])
            if cand != host and (reg in popular or cand in popular):
                return scheme + cand + rest
    return None


def chat_urls(chat: dict) -> list[str]:
    """All links in the screenshot (theirs first). Remembers who posted each one in chat['url_side']."""
    from .textclean import extract_urls
    found = []
    for m in sorted(chat["messages"], key=lambda m: m["side"] != "them"):
        m["text"] = join_split_urls(m["text"])
        for u in extract_urls(m["text"]):
            found.append((u, m["side"]))
    urls, side, keys = [], {}, []
    key = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())   # OCR may drop "_" or "-" in one copy of a link
    for u, s in found:                     # a link cut short by OCR is a prefix of the full one: keep the longest
        k = key(u)
        if any(o != u and key(o).startswith(k) and key(o) != k for o, _ in found) or k in keys:
            continue
        urls.append(u)
        keys.append(k)
        side[u] = s
    chat["url_side"] = side
    return urls


def add_link_checks(r: dict, links: list[dict]) -> dict:
    """Merge sandbox-VM link results into a screenshot verdict."""
    r.setdefault("notes", [])
    owner = r["chat"].get("url_side", {})
    for l in links:
        res = l.get("result") or {}
        url = l.get("checked_url") or l["url"]
        l["side"] = owner.get(l["url"], "them")
        if l["side"] == "you":            # your own link: informative only, never makes the chat a "scam"
            if res.get("verdict") in ("DANGEROUS", "SUSPICIOUS"):
                r["notes"].append(f"the link you sent ({url[:60]}) looks {res['verdict'].lower()} in the sandbox VM")
            continue
        if "error" in res and not res.get("dns_failed"):
            continue
        if res.get("dns_failed"):
            r["findings"].append({"score": 1, "finding": f"link {url[:60]} points to a domain that does not exist"})
            continue
        top = "; ".join(f["finding"] for f in res.get("findings", []) if f["score"] > 0)[:150]
        if res.get("verdict") == "DANGEROUS":
            r["findings"].append({"score": 6, "finding": f"sandbox VM opened {url[:60]}: {top}"})
        elif res.get("verdict") == "SUSPICIOUS":
            r["findings"].append({"score": 3, "finding": f"sandbox VM opened {url[:60]}: {top}"})
    r["findings"] = sorted([f for f in r["findings"] if f["score"]], key=lambda f: -f["score"])
    r["score"] = sum(f["score"] for f in r["findings"])
    r["verdict"] = "DANGEROUS" if r["score"] >= 6 else "SUSPICIOUS" if r["score"] >= 3 else "SAFE"
    r["links"] = links
    r["own_only"] = not any(m["side"] == "them" for m in r["chat"]["messages"])
    if r["own_only"]:
        r["verdict"], r["score"], r["findings"] = "SAFE", 0, []
    return r
