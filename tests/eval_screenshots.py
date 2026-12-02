"""
Screenshot regression test: runs every screenshot in tests/screenshots/ through the
same pipeline as the bot (OCR -> parse_chat -> analyze_chat) and compares the
verdict with tests/screenshots/expected.json.

  expected values: "SAFE", "SCAM" (= DANGEROUS or SUSPICIOUS), "WARN" (any non-SAFE),
                   "BOTCHAT" (a screenshot of our own bot chat -> must not be judged)

The screenshots themselves are private chats and are git-ignored; expected.json
(only file names + labels) is committed. OCR results are cached next to each image
(*.ocr.json) so the test is fast; delete them to re-run OCR.

Usage:  python tests/eval_screenshots.py [--ocr]   (--ocr: re-run OCR through the sandbox client)
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sandbox"))
from src.chat_screenshot import LOOKALIKE, analyze_chat, is_bot_report, parse_chat  # noqa: E402

BOT_NAMES = {"spam detector", "spamiano_bot", "@spamiano_bot"}
from src.predictor import Predictor  # noqa: E402

DIR = ROOT / "tests" / "screenshots"


def main():
    expected = json.loads((DIR / "expected.json").read_text())
    pred = Predictor()
    client = None
    ok = 0
    rows = []
    for name, want in expected.items():
        img, cache = DIR / name, DIR / (pathlib.Path(name).stem + ".ocr.json")
        if "--ocr" in sys.argv or not cache.exists():
            if not img.exists():
                rows.append((name, want, "MISSING", False)); continue
            if client is None:
                from client import SandboxClient
                client = SandboxClient()
            cache.write_text(json.dumps(client.analyze_image(img.read_bytes()), ensure_ascii=False))
        chat = parse_chat(json.loads(cache.read_text()))
        r = analyze_chat(chat, pred)
        them = [m for m in chat["messages"] if m["side"] == "them"]
        reports = [m for m in chat["messages"] if is_bot_report(m["text"])]
        if (chat.get("contact") or "").translate(LOOKALIKE).lower().strip() in BOT_NAMES or (reports and len(reports) * 2 >= len(them)):
            v = "BOTCHAT"
        elif not them:
            v = "SAFE"                      # only your own messages
        else:
            v = r["verdict"]
        good = (v == want) if want in ("SAFE", "BOTCHAT") else (v not in ("SAFE", "BOTCHAT"))
        ok += good
        rows.append((name, want, f"{v} (score {r['score']}, {r['chat']['chat_type']})", good))
        if not good or "-v" in sys.argv:
            for f in r["findings"]:
                print(f"      {name}: +{f['score']} {f['finding'][:110]}")
    print(f"\n{'screenshot':<34} {'expected':<8} got")
    for name, want, got, good in rows:
        print(f"{'OK ' if good else 'XX '}{name:<31} {want:<8} {got}")
    print(f"\n{ok}/{len(rows)} correct")
    return ok == len(rows)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
