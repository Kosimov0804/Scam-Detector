"""
Payment receipts (Click, Payme, Uzum, bank apps): find signs that a "payment sent" screenshot is fake.

A picture can prove that a receipt is FAKE (e.g. it is dated tomorrow) but never that it is real: a careful
forgery has correct dates. So the best result here is "NO_SIGNS", and the reply always says to check the balance.

Checks
  * date / time later than the moment the picture was sent   -> impossible, the payment has not happened yet
  * a date that does not exist (31 noyabr)
  * commission percent that does not match the commission sum
"""
import datetime as dt
import re

TASHKENT = dt.timezone(dt.timedelta(hours=5))      # Uzbekistan has no daylight saving time
CLOCK_SLACK = dt.timedelta(minutes=10)             # phone / server clocks differ a little
TZ_SLACK = dt.timedelta(hours=9)                   # the easternmost time zone (UTC+14) is 9 h ahead of Tashkent
NO_YEAR_WINDOW = dt.timedelta(days=60)             # "31 dek" read on 2 January is last year, not 363 days ahead

_APOS = r"['`´ʻʼ‘’]?"
_MONTHS = [("yan|jan|янв", 1), ("fev|feb|фев", 2), ("mar|мар", 3), ("apr|апр", 4), ("may|мая|май", 5), ("iyun|iyn|jun|июн", 6),
           ("iyul|iyl|jul|июл", 7), ("avg|aug|авг", 8), ("sen|sep|сен", 9), ("okt|oct|окт", 10), ("noy|nov|ноя", 11),
           ("dek|dec|дек", 12)]
_MONTH = "|".join(m for m, _ in _MONTHS)
_TIME = r"(?:\D{0,8}?(?P<H>[01]?\d|2[0-3])[:.](?P<M>[0-5]\d)(?:[:.][0-5]\d)?(?!\d))?"
DATE_RES = [
    re.compile(rf"(?i)(?<!\d)(?P<y>20\d\d)[-./](?P<m>\d\d)[-./](?P<d>\d\d)(?!\d){_TIME}"),                  # 2026-12-08 13:40
    re.compile(rf"(?i)(?<!\d)(?P<d>\d\d)[-./](?P<m>\d\d)[-./](?P<y>20\d\d)(?!\d){_TIME}"),                  # 08.12.2026 13:40
    re.compile(rf"(?i)(?<!\d)(?P<d>\d{{1,2}})[\s\-]*(?P<mon>{_MONTH})[^\W\d]*\.?,?(?:\s*(?P<y>20\d\d)(?!\d))?{_TIME}"),  # 08 dek 13:40
]
SUCCESS_RE = re.compile(rf"(?i)^\W*(?:to{_APOS}lov |o{_APOS}tkazma |pul )?(?:muvaffaqiyatli(?: \w+){{0,2}}|успешно(?: \w+)?|"
                        rf"(?:платеж|платёж|перевод) (?:успеш\w+|выполнен)|success(?:ful(?:ly)?)?|(?:payment|transfer) success\w*|"
                        rf"to{_APOS}landi|o{_APOS}tkazildi)\W*$")
_CUR = rf"(?:so{_APOS}m|сум|cy[mм]|uzs)"
_NUM = r"\d{1,3}(?:[ ., ]\d{3})+|\d{3,}"
AMOUNT_RE = re.compile(rf"(?i)^\W*(?P<n>{_NUM})(?:[.,]\d\d)?\s*{_CUR}\W*$")
FEE_RE = re.compile(rf"(?i)(?:komissiya|комиссия|commission|fee)\D{{0,4}}(?P<p>\d+(?:[.,]\d+)?)\s*%\D{{0,4}}(?P<n>{_NUM}|\d+)(?:[.,]\d\d)?\s*{_CUR}")
EXTRA_RES = [re.compile(p) for p in (
    r"(?i)komissiya|комиссия|commission",
    r"\d{4,6}\s*[*•·xX]{2,}\s*\d{4}|[*•·]{4}\s*\d{4}",                                                   # masked card number
    r"(?i)^\W*(?:click|payme|uzum(?: bank)?|paynet|apelsin|alif|anorbank|xazna|paylov|upay|humo|uzcard|tbc(?: bank)?)\W*$",
    rf"(?i)to{_APOS}lov ma{_APOS}lumotlari|yana\s*o{_APOS}tkazish|chek(?:ni)? |kvitansiya|квитанция|receipt|qabul qiluvchi|получатель",
)]

UI_RE = re.compile(rf"(?i)^\W*(?:tayyor|готово|done|yuborish|yana|yana\s*o{_APOS}tkazish|o{_APOS}tkazish|saralangan\w*|\w{{0,4}}\s*qo{_APOS}shish|"
                   rf"to{_APOS}lov ma{_APOS}lumotlari|komissiyasiz qanday o{_APOS}tkazish mumkin|click|payme|uzum(?: bank)?|paynet|"
                   rf"\d{{4,6}}\s*[*•·xX]{{2,}}\s*\d{{4}})\W*$")


def without_receipt(ocr: dict, receipt: dict) -> dict:
    """The same picture without the receipt's own words, so that they are not judged as chat messages."""
    x1, y1, x2, y2 = receipt["box"]
    gap = 5 * receipt["letter"]
    ui = [l["box"] for l in ocr["lines"] if UI_RE.match(l.get("text", ""))]
    grown = True
    while grown:                                    # add the buttons and labels of the same receipt, piece by piece
        grown = False
        for b in list(ui):
            if b[1] <= y2 + gap and b[3] >= y1 - gap and b[0] <= x2 + gap and b[2] >= x1 - gap:
                x1, y1, x2, y2 = min(x1, b[0]), min(y1, b[1]), max(x2, b[2]), max(y2, b[3])
                ui.remove(b)
                grown = True
    inside = lambda b: x1 - 5 <= (b[0] + b[2]) / 2 <= x2 + 5 and y1 - 5 <= (b[1] + b[3]) / 2 <= y2 + 5  # noqa: E731
    return {**ocr, "lines": [l for l in ocr["lines"] if not inside(l["box"])]}


def _int(s: str) -> int:
    return int(re.sub(r"\D", "", s))


def _parse_date(text: str, sent: dt.datetime):
    """-> (datetime or None if such a date does not exist, has_time), or None when the text holds no date."""
    for rx in DATE_RES:
        m = rx.search(text)
        if not m:
            continue
        g = m.groupdict()
        month = int(g["m"]) if g.get("m") else next(n for p, n in _MONTHS if re.match(rf"(?i)(?:{p})", g["mon"]))
        has_time = g["H"] is not None
        clock = (int(g["H"]), int(g["M"])) if has_time else (0, 0)
        year = int(g["y"]) if g.get("y") else sent.year
        try:
            when = dt.datetime(year, month, int(g["d"]), *clock, tzinfo=TASHKENT)
        except ValueError:
            return None, has_time
        if not g.get("y") and when - sent > NO_YEAR_WINDOW:
            when = when.replace(year=year - 1) if (month, when.day) != (2, 29) else when
        return when, has_time
    return None


def check_receipt(ocr: dict, sent: dt.datetime) -> dict | None:
    """ocr: output of image_ocr; sent: when the picture was sent (timezone-aware). None = not a payment receipt."""
    sent = sent.astimezone(TASHKENT)
    lines = [l for l in ocr.get("lines", []) if l.get("text", "").strip()]
    amounts = [(l, _int(m["n"])) for l in lines if (m := AMOUNT_RE.match(l["text"]))]
    if not amounts:
        return None
    success = any(SUCCESS_RE.match(l["text"]) for l in lines)
    extras = sum(any(rx.search(l["text"]) for l in lines) for rx in EXTRA_RES)
    dates = [(l, d) for l in lines if len(l["text"]) <= 45 and (d := _parse_date(l["text"], sent))]
    # success word + one more receipt element; without the word (Cyrillic is read badly) the rest must be clear
    if not ((success and extras >= 1) or (dates and extras >= 2)):
        return None
    main, amount = max(amounts, key=lambda a: a[0]["box"][3] - a[0]["box"][1])          # the sum in the biggest letters
    out = {"verdict": "NO_SIGNS", "amount": amount, "sent": sent, "date": None, "has_time": False, "problems": []}
    core = [main] + [l for l in lines if SUCCESS_RE.match(l["text"]) or FEE_RE.search(l["text"])]

    def add(kind, verdict, **kw):
        out["problems"].append({"kind": kind, **kw})
        if out["verdict"] != "DANGEROUS":
            out["verdict"] = verdict

    if dates:
        line, (when, has_time) = min(dates, key=lambda x: abs(x[0]["box"][1] - main["box"][1]))   # the date next to the sum
        out.update(date=when, has_time=has_time)
        core.append(line)
        sure = line.get("score", 1) >= 0.9                                                # a badly read digit is no proof
        if when is None:
            add("no_such_date", "SUSPICIOUS", text=line["text"])
        else:
            ahead = when - sent
            if ahead > CLOCK_SLACK:
                add("future", "DANGEROUS" if ahead > TZ_SLACK and sure else "SUSPICIOUS")
    for l in lines:
        m = FEE_RE.search(l["text"])
        if not m:
            continue
        p = m["p"].replace(",", ".")
        pct = float(p) if "." in p or not re.match(r"0\d", p) else float(f"0.{p[1:]}")     # "0.5%" is sometimes read as "05%"
        fee = _int(m["n"])
        # the shown sum may or may not include the commission
        if all(abs(base * pct / 100 - fee) > max(100, 0.05 * fee) for base in (amount, amount - fee)):
            add("fee", "SUSPICIOUS", pct=pct, fee=fee, expected=round(amount * pct / 100))
        break
    boxes = [l["box"] for l in core]
    out["box"] = [min(b[0] for b in boxes), min(b[1] for b in boxes), max(b[2] for b in boxes), max(b[3] for b in boxes)]
    out["letter"] = main["box"][3] - main["box"][1]
    return out
