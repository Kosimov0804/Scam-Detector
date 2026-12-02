"""
Telegram bot — the user interface of the project.

What the user does                       What happens
---------------------------------------  ------------------------------------------------
forwards / pastes a suspicious message   our text model + URL model (+ rules) -> verdict;
                                         links are opened ONLY inside the sandbox VM
sends a file (.apk, .exe, .zip, .pdf...) file bytes go straight from Telegram's servers
                                         to the sandbox VM (never saved on the host)
/report spam | /report ham (as a reply)  saves the message to data/collected/bot_reports.csv
                                         -> our own collected data for the next training
/about                                   how it works + model metrics

Run:  python bot/bot.py      (needs TELEGRAM_BOT_TOKEN in .env)
"""
import asyncio
import csv
import datetime as dt
import html
import logging
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sandbox"))

from telegram import Update  # noqa: E402
from telegram.constants import ParseMode  # noqa: E402
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters  # noqa: E402

from client import SandboxClient  # noqa: E402
from src.predictor import DANGEROUS, ORDER, SAFE, SUSPICIOUS, Predictor  # noqa: E402


def load_env():
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env()
logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s", level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("bot")

PRED = Predictor()
SANDBOX = SandboxClient()
REPORTS = ROOT / "data" / "collected" / "bot_reports.csv"
MAX_TG_FILE = 20 * 1024 * 1024  # Telegram Bot API download limit
ICON = {SAFE: "✅", SUSPICIOUS: "⚠️", DANGEROUS: "⛔", "LOW_RISK": "🟢"}
TITLE = {SAFE: "Looks safe", SUSPICIOUS: "Suspicious", DANGEROUS: "DANGEROUS — do not open", "LOW_RISK": "No threats found"}
ADVICE = {
    SAFE: "No spam or scam signs found. Still, never share login codes or card data.",
    SUSPICIOUS: "Be careful: don't open links, don't install anything, don't share codes, phone number or card data.",
    DANGEROUS: "This is very likely a scam or malware. Don't open the link / file, don't install it. Block and report the sender.",
}


def esc(s) -> str:
    return html.escape(str(s))


def message_text(msg) -> str:
    return (msg.text or msg.caption or "").strip()


def bar(p: float) -> str:
    n = round(p * 10)
    return "█" * n + "░" * (10 - n)


async def deep_check_urls(urls: list[dict]) -> list[dict]:
    """Open links inside the VM (max 3), in a thread so the bot stays responsive."""
    out = []
    if not urls or not await asyncio.to_thread(SANDBOX.available) or SANDBOX.mode == "local":
        return out
    for u in urls[:3]:
        try:
            out.append(await asyncio.to_thread(SANDBOX.analyze_url, u["url"]))
        except Exception as e:
            out.append({"url": u["url"], "error": str(e)[:100]})
    return out


def merge_verdict(v: str, sandbox_verdict: str) -> str:
    sv = {"LOW_RISK": SAFE}.get(sandbox_verdict, sandbox_verdict)
    return sv if sv in ORDER and ORDER[sv] > ORDER[v] else v


def render_text_result(r: dict, deep: list[dict]) -> str:
    v = r["verdict"]
    for d in deep:
        if "verdict" in d:
            v = merge_verdict(v, d["verdict"])
    lines = [f"{ICON[v]} <b>{TITLE[v]}</b>", "",
             f"🤖 AI spam score: <code>{bar(r['spam_prob'])}</code> {r['spam_prob']:.0%}"]
    for u in r["urls"][:5]:
        lines.append(f"🔗 <code>{esc(u['url'][:70])}</code>\n    phishing score {u['prob']:.0%}" +
                     (f" — {esc('; '.join(u['flags'][:3]))}" if u["flags"] else ""))
    if r["reasons"]:
        lines += ["", "<b>Why:</b>"] + [f"• {esc(x)}" for x in r["reasons"][:6]]
    for d in deep:
        lines += ["", f"🧪 <b>Sandbox VM opened</b> <code>{esc(d.get('url', '')[:60])}</code>"]
        if "error" in d:
            lines.append(f"   could not check: {esc(d['error'])}")
            continue
        if d.get("final_url") and d["final_url"] != d.get("url"):
            lines.append(f"   ↪ ends at <code>{esc(d['final_url'][:70])}</code>")
        if d.get("title"):
            lines.append(f"   page title: “{esc(d['title'][:60])}”")
        for f in d.get("findings", [])[:5]:
            if f["score"] > 0 or not d.get("findings"):
                lines.append(f"   • {esc(f['finding'])}")
        lines.append(f"   sandbox verdict: {ICON.get(d['verdict'], '')} {d['verdict']}")
    lines += ["", f"💡 {ADVICE[v]}"]
    return "\n".join(lines)


def render_file_result(name: str, r: dict) -> str:
    if "error" in r:
        return f"❗ Could not analyse <b>{esc(name)}</b>: {esc(r['error'])}"
    v = r["verdict"]
    info = r.get("info", {})
    lines = [f"{ICON.get(v, '')} <b>{TITLE.get(v, v)}</b>  (risk score {r['score']})",
             f"📄 <code>{esc(name)}</code> — {esc(info.get('type', '?')).upper()}, {info.get('size', 0) // 1024} KB",
             f"🔒 analysed in: {esc(r.get('mode', '?'))}"]
    if info.get("package"):
        lines.append(f"📦 package <code>{esc(info['package'])}</code> “{esc(info.get('app_name') or '')}”")
    if r["findings"]:
        lines += ["", "<b>Findings:</b>"] + [f"• {esc(f['finding'])}" for f in r["findings"][:10]]
    else:
        lines += ["", "No dangerous behaviour found by static analysis."]
    lines += ["", f"<code>sha256 {info.get('sha256', '')[:32]}…</code>",
              "💡 " + (ADVICE[DANGEROUS] if v == DANGEROUS else ADVICE[SUSPICIOUS] if v == SUSPICIOUS else
                      "Low risk does not mean 100% safe — only install apps from Google Play / official sites.")]
    return "\n".join(lines)


# ---------------------------------------------------------------- handlers
async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 I check Telegram messages for <b>spam, scams, phishing links and malicious files</b>.\n\n"
        "• <b>Forward</b> me a suspicious message or paste its text\n"
        "• Send me a <b>file</b> (.apk, .exe, .zip, .pdf …) — I open it only inside an isolated virtual machine\n"
        "• Reply to a message with /report spam or /report ham to help improve the AI\n"
        "• /about — how it works", parse_mode=ParseMode.HTML)


async def about(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    tm, um = PRED.text_meta, PRED.url_meta
    t, u = tm["test_report"], um["test_report"]
    sb = "online ✅" if await asyncio.to_thread(SANDBOX.available) else "offline ❌"
    await update.message.reply_text(
        "<b>How it works</b>\n"
        f"1️⃣ Message model: {esc(tm['experiment']['approach'])} ({esc(tm['experiment']['what_changed'])})\n"
        f"    test F1 {t['f1']:.3f}, precision {t['precision']:.3f}, recall {t['recall']:.3f}\n"
        f"2️⃣ Link model: {esc(um['experiment']['approach'])} ({esc(um['experiment']['what_changed'])})\n"
        f"    test F1 {u['f1']:.3f}\n"
        f"3️⃣ Sandbox VM ({esc(SANDBOX.mode)} mode): {sb}\n"
        "    opens links and analyses files in a disposable virtual machine\n\n"
        "Models were written and trained from scratch by our team (IUT AI course, Fall 2026).",
        parse_mode=ParseMode.HTML)


async def on_text(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    text = message_text(msg)
    if not text:
        return
    r = PRED.analyze_text(text)
    log.info("text verdict=%s spam=%.2f urls=%d", r["verdict"], r["spam_prob"], len(r["urls"]))
    wait = None
    if r["urls"] and SANDBOX.mode != "local":
        wait = await msg.reply_text("🔎 checking the link(s) inside the sandbox VM…")
    deep = await deep_check_urls(r["urls"])
    out = render_text_result(r, deep)
    if wait:
        await wait.edit_text(out, parse_mode=ParseMode.HTML, disable_web_page_preview=True)
    else:
        await msg.reply_text(out, parse_mode=ParseMode.HTML, disable_web_page_preview=True)
    # a file + caption: also analyse the caption's text (handled above) — file handled in on_file


async def on_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    doc = msg.document
    name = doc.file_name or "file"
    if doc.file_size and doc.file_size > MAX_TG_FILE:
        await msg.reply_text("⚠️ File is larger than 20 MB (Telegram bot limit) — I can't download it. "
                             "Treat unknown large .apk/.exe files as dangerous.")
        return
    if not await asyncio.to_thread(SANDBOX.available):
        await msg.reply_text("⚠️ Sandbox VM is offline, so I won't touch this file. "
                             "Admin: run sandbox/vm/start_vm.sh")
        return
    wait = await msg.reply_text(f"🧪 analysing <code>{esc(name)}</code> inside the sandbox…", parse_mode=ParseMode.HTML)
    f = await doc.get_file()
    data = bytes(await f.download_as_bytearray())   # stays in memory, never written to the host disk
    try:
        r = await asyncio.to_thread(SANDBOX.analyze_file, data, name)
    except Exception as e:
        r = {"error": str(e)[:200]}
    out = render_file_result(name, r)
    if message_text(msg):  # caption text: run the message model too
        t = PRED.analyze_text(message_text(msg))
        out += f"\n\n📝 Caption: {ICON[t['verdict']]} {t['verdict']} (spam score {t['spam_prob']:.0%})"
    await wait.edit_text(out, parse_mode=ParseMode.HTML, disable_web_page_preview=True)


async def report(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    target = msg.reply_to_message
    label = (ctx.args[0].lower() if ctx.args else "")
    if not target or label not in ("spam", "ham", "scam", "safe"):
        await msg.reply_text("Reply to a message with  /report spam  or  /report ham")
        return
    text = message_text(target)
    if not text:
        await msg.reply_text("That message has no text.")
        return
    REPORTS.parent.mkdir(parents=True, exist_ok=True)
    new = not REPORTS.exists()
    with open(REPORTS, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["text", "label", "source", "collected_by", "date"])
        w.writerow([text, "spam" if label in ("spam", "scam") else "ham", "telegram_bot_report",
                    f"user{update.effective_user.id % 100000}", dt.date.today().isoformat()])
    await msg.reply_text("🙏 Thanks! Saved to our dataset — it will be used in the next training run.")


async def on_error(update, ctx: ContextTypes.DEFAULT_TYPE):
    log.exception("handler error", exc_info=ctx.error)
    if isinstance(update, Update) and update.effective_message:
        await update.effective_message.reply_text("😕 Something went wrong while checking this. Please try again.")


def main():
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        sys.exit("Set TELEGRAM_BOT_TOKEN in .env (get one from @BotFather)")
    log.info("sandbox mode=%s available=%s", SANDBOX.mode, SANDBOX.available())
    async def post_init(application):
        await application.bot.set_my_commands([
            ("start", "how to use the bot"),
            ("about", "how it works + model accuracy"),
            ("report", "reply to a message: /report spam or /report ham"),
        ])

    app = Application.builder().token(token).concurrent_updates(True).post_init(post_init).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", start))
    app.add_handler(CommandHandler("about", about))
    app.add_handler(CommandHandler("report", report))
    app.add_handler(MessageHandler(filters.Document.ALL, on_file))
    app.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)
    log.info("bot is running — press Ctrl+C to stop")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
