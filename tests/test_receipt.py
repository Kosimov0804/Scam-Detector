"""
Fake payment receipts: python tests/test_receipt.py
The receipts are written here as OCR lines with invented data (no real person's receipt is in the repository).
"""
import datetime as dt
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from src.chat_screenshot import is_bot_chat_header, is_bot_report, parse_chat  # noqa: E402
from src.receipt import TASHKENT, check_receipt, without_receipt  # noqa: E402
from src.uz import chek_javobi  # noqa: E402


def ocr(*texts, score=0.97):
    return {"lines": [{"text": t, "score": score, "box": [0, i * 50, 300, i * 50 + (45 if "so'm" in t and "%" not in t else 30)]}
                      for i, t in enumerate(texts)]}


def click(date, fee="Komissiya: 1% (6 000 so'm)", amount="600 000 so'm", **kw):
    return ocr("13:40", "click", "Muvaffaqiyatli", date, amount, fee, "ISM F. FAMILIYA", "860000****0000", "Tayyor", **kw)


NOW = dt.datetime(2026, 12, 7, 11, 52, tzinfo=TASHKENT)
JAN = dt.datetime(2027, 1, 2, 10, 0, tzinfo=TASHKENT)
CASES = [   # name, ocr, sent, expected verdict (None = not a receipt)
    ("dated tomorrow", click("08 dek 13:40"), NOW, "DANGEROUS"),
    ("dated tomorrow, server clock in UTC", click("08 dek 13:40"), NOW.astimezone(dt.timezone.utc), "DANGEROUS"),
    ("dated tomorrow, numeric", click("08.12.2026 13:40"), NOW, "DANGEROUS"),
    ("dated tomorrow, Russian", click("8 декабря 2026, 13:40"), NOW, "DANGEROUS"),
    ("dated tomorrow, ISO", click("2026-12-08 13:40:11"), NOW, "DANGEROUS"),
    ("dated tomorrow, no time", click("8 dekabr 2026"), NOW, "DANGEROUS"),
    ("dated tomorrow but badly read", click("08 dek 13:40", score=0.7), NOW, "SUSPICIOUS"),
    ("two hours ahead (could be a time zone)", click("07 dek 13:52"), NOW, "SUSPICIOUS"),
    ("just now, clocks differ by 3 minutes", click("07 dek 11:55"), NOW, "NO_SIGNS"),
    ("just paid", click("07 dek 11:50"), NOW, "NO_SIGNS"),
    ("paid today, no time shown", click("07.12.2026"), NOW, "NO_SIGNS"),
    ("five days old", click("02 dek 09:10"), NOW, "NO_SIGNS"),
    ("31 December seen on 2 January", click("31 dek 22:15"), JAN, "NO_SIGNS"),
    ("a date that does not exist", click("31 noy 10:00"), NOW, "SUSPICIOUS"),
    ("wrong commission", click("07 dek 11:50", fee="Komissiya: 1% (600 so'm)"), NOW, "SUSPICIOUS"),
    ("0.5% commission read as 05%", click("07 dek 11:50", fee="Komissiya: 05% (3 000 so'm)"), NOW, "NO_SIGNS"),
    ("no commission", click("07 dek 11:50", fee="Komissiya: 0% (0 so'm)"), NOW, "NO_SIGNS"),
    ("failed payment is not a success receipt", ocr("Muvaffaqiyatsiz", "600 000 so'm"), NOW, None),
    ("chat that mentions money", ocr("Salom, 08 dek kuni kelasanmi?", "600 000 so'm bo'ladi", "Muvaffaqiyatli o'tdi imtihon, rahmat sizga"), NOW, None),
    ("shop price list", ocr("Krossovka", "600 000 so'm", "Yetkazib berish 08 dek"), NOW, None),
]


def line(text, x, y, h=30, w=None):
    return {"text": text, "score": 0.97, "box": [x, y, x + (w or 13 * len(text)), y + h], "bg": [40, 40, 40], "fg": [230, 230, 230],
            "tail_ink": 0.0}


def chat_with_receipt(name="Sotuvchi"):
    """A protected chat: header, "bot manages this chat" bar, a receipt picture, then a message under it."""
    return {"width": 720, "height": 1560, "lines": [
        line(name, 200, 80, 40), line("App" if name == "Spam/Scam Detector" else "online", 200, 120),
        line("Spam/Scam Detector", 107, 188), line("Stop", 531, 199), line("bot manages this chat", 106, 222),
        line("Muvaffaqiyatli", 496, 472, 22, 112), line("08 dek 13:40", 521, 495, 17, 60), line("600 000 so'm", 471, 515, 32, 163),
        line("Komissiya: 1% (6 000 so'm)", 480, 552, 17, 140), line("ISM F. FAMILIYA", 471, 593, 17, 98),
        line("860000**0000", 469, 611, 17, 83), line("Yuborish", 584, 650, 17, 68), line("Yana", 475, 746, 15, 29),
        line("o'tkazish", 465, 756, 18, 47), line("Saralanganla", 580, 744, 17, 67), line("rga qo'shish", 585, 757, 18, 60),
        line("Komissiyasiz qanday o'tkazish mumkin", 450, 824, 16, 195), line("Tayyor", 526, 860, 25, 51),
        line("Pul tashladim, kodni yuboring", 60, 1000)]}


def check_chats():
    o = chat_with_receipt()
    text = " ".join(m["text"] for m in parse_chat(without_receipt(o, check_receipt(o, NOW)))["messages"])
    reply = "Bu suhbatda firibgarlik belgilari topilmadi"
    return [
        ("receipt inside a chat is found", check_receipt(o, NOW)["verdict"] == "DANGEROUS"),
        ("its text is not judged as messages", not any(w in text for w in ("FAMILIYA", "Muvaffaqiyatli", "Tayyor", "860000"))),
        ("the real message under it is kept", "kodni yuboring" in text),
        ("the 'bot manages this chat' bar is ignored", "manages" not in text and "Detector" not in text),
        ("somebody else's protected chat is not our chat", not is_bot_chat_header(o, {"spam/scam detector"})),
        ("our own chat is recognised", is_bot_chat_header(chat_with_receipt("Spam/Scam Detector"), {"spam/scam detector"})),
        ("our Uzbek reply is recognised", is_bot_report(reply) and is_bot_report("xabar 0% firibgarlikka o\u2018xshaydi")),
        ("a scam message is not taken for our reply", not is_bot_report("Tabriklaymiz! Siz yutdingiz, kodni yuboring")),
    ]


def main():
    bad = 0
    extra = check_chats()
    for name, good in extra:
        bad += not good
        print(f"{'OK ' if good else 'XX '}{name}")
    for name, o, sent, want in CASES:
        r = check_receipt(o, sent)
        got = r and r["verdict"]
        bad += got != want
        print(f"{'OK ' if got == want else 'XX '}{name:<42} {got}")
        if r:
            assert "None" not in chek_javobi(r)
    print(f"\n{len(CASES) + len(extra) - bad}/{len(CASES) + len(extra)} correct")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
