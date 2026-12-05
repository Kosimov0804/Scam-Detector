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
import json
import logging
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sandbox"))

from telegram import Update  # noqa: E402
from telegram.constants import ParseMode  # noqa: E402
from telegram.error import NetworkError, RetryAfter, TimedOut  # noqa: E402
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters  # noqa: E402

from client import SandboxClient  # noqa: E402
import business  # noqa: E402  (bot/business.py)
from src.chat_screenshot import chat_findings  # noqa: E402,F401  (used by business.py)
from src.chat_screenshot import (LOOKALIKE, SCAM_EXPLAIN, add_link_checks, analyze_chat, chat_urls,  # noqa: E402
                                 is_bot_report, ocr_fixed_url, parse_chat)
from src.predictor import _release_memory as release_memory  # noqa: E402
from src.predictor import (ASK_RE, CODE_ASK_RE, DANGEROUS, ORDER, SAFE, SUSPICIOUS, Predictor,  # noqa: E402
                           government_site, telegram_link)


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
ICON = {SAFE: "✅", SUSPICIOUS: "⚠️", DANGEROUS: "⛔", "LOW_RISK": "🟢", "UNCHECKED": "❔"}
TITLE = {SAFE: "Looks safe", SUSPICIOUS: "Suspicious", DANGEROUS: "DANGEROUS — do not open", "LOW_RISK": "No threats found",
         "UNCHECKED": "Could not check the file itself"}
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


MAX_LINKS = 5


async def vm_check_links(urls: list[str], from_ocr: bool = False, depth: int = 0) -> list[dict]:
    """Open EVERY link (up to MAX_LINKS) inside the sandbox VM, in parallel threads.
    from_ocr: if a link read from a screenshot points to a domain that doesn't exist but a corrected
    version (OCR confusions 0/o, 1/l, rn/m ...) is a popular site, check the corrected link instead."""
    if not urls or SANDBOX.mode == "local" or not await asyncio.to_thread(SANDBOX.available):
        return []

    async def one(url):
        gov = government_site(url)
        if gov:                                            # official government website: trusted, not opened
            return {"url": url, "result": {"url": url, "kind": "gov", "verdict": "LOW_RISK", "gov": gov, "findings": []}}
        tg = telegram_link(url)
        if tg and tg["kind"] in ("channel", "post"):
            return {"url": url, "result": await check_telegram(url, depth)}
        if tg:                                             # bots / invites / stickers: not opened
            return {"url": url, "result": {"url": url, "kind": "tg_" + tg["kind"], "verdict": "LOW_RISK", "findings": [],
                                           "name": tg.get("name")}}
        try:
            res = await asyncio.to_thread(SANDBOX.analyze_url, url)
        except Exception as e:
            return {"url": url, "result": {"url": url, "error": str(e)[:100]}}
        item = {"url": url, "result": res}
        fixed = ocr_fixed_url(url, PRED.popular) if from_ocr and res.get("dns_failed") else None
        if fixed:
            try:
                res2 = await asyncio.to_thread(SANDBOX.analyze_url, fixed)
            except Exception:
                res2 = {}
            if res2 and not res2.get("dns_failed") and "error" not in res2:
                item.update(checked_url=fixed, ocr_fixed=True, result=res2)
        return item

    return list(await asyncio.gather(*(one(u) for u in urls[:MAX_LINKS])))


async def check_telegram(url: str, depth: int = 0) -> dict:
    """Open a public Telegram channel / post in the VM, score every post with our model and check the links
    inside the posts (same rules: government allowlist, VM). Links to other channels are not followed further."""
    try:
        tg = await asyncio.to_thread(SANDBOX.analyze_telegram, url)
    except Exception as e:  # noqa: BLE001
        return {"url": url, "kind": "telegram", "verdict": "LOW_RISK", "error": str(e)[:100], "findings": []}
    res = {"url": url, "kind": "telegram", "tg_kind": tg.get("kind"), "title": tg.get("title") or "",
           "verified": tg.get("verified"), "subscribers": tg.get("subscribers"), "findings": [], "posts_checked": 0,
           "flagged_posts": [], "links": [], "verdict": "LOW_RISK"}
    if "error" in tg:
        res["error"] = tg["error"]
        return res
    worst = "LOW_RISK"
    name = (telegram_link(url) or {}).get("name", "").lower()
    post_links = []
    verified = bool(tg.get("verified"))
    for p in tg.get("posts", []):
        text = p.get("text", "")
        if len(text.split()) >= 3:
            res["posts_checked"] += 1
            r = PRED.analyze_text(text)
            # Channel posts are announcements: promotional style is normal there. A post counts only with a real
            # scam signal (asks for codes / personal data, pushes an app file or a bot), and for VERIFIED channels
            # only the hard signals count (codes, malware files); dangerous links are judged below by the VM.
            hard = bool(CODE_ASK_RE.search(text) or r["risky_files"])
            soft = bool(ASK_RE.search(text) or r["bots"])
            flagged = hard or (not verified and soft and r["spam_prob"] >= 0.98)
            if flagged:
                v = DANGEROUS if hard else SUSPICIOUS
                res["flagged_posts"].append({"id": p["id"], "verdict": v, "text": text[:160],
                                             "reason": (r["reasons"] or [""])[0]})
                worst = max(worst, v, key=lambda x: RANKV.get(x, 0))
        for l in p.get("links", []):
            t = telegram_link(l)
            if t and t.get("name", "").lower() == name:   # links between posts of the same channel
                continue
            if l not in post_links:
                post_links.append(l)
    if depth == 0 and post_links:                          # links inside the posts: check them too (one level deep)
        res["links"] = await vm_check_links(post_links[:MAX_LINKS], depth=1)
        for item in res["links"]:
            worst = max(worst, item["result"].get("verdict", "LOW_RISK"), key=lambda v: RANKV.get(v, 0))
    elif post_links:
        res["links_not_followed"] = len(post_links)
    res["verdict"] = worst
    n_flag = len(res["flagged_posts"])
    if n_flag:
        res["findings"].append({"score": 3 if worst == SUSPICIOUS else 6,
                                "finding": f"{n_flag} of {res['posts_checked']} checked posts look like spam/scam"})
    for item in res["links"]:
        v = item["result"].get("verdict")
        if v in (SUSPICIOUS, DANGEROUS):
            res["findings"].append({"score": 3 if v == SUSPICIOUS else 6,
                                    "finding": f"a post links to {item['url'][:60]} — {v.lower()} in the sandbox VM"})
    return res


RANKV = {"LOW_RISK": 0, "SAFE": 0, "UNCHECKED": 0, SUSPICIOUS: 1, DANGEROUS: 2}


def trusted_link(d: dict) -> bool:
    """A checked link we trust: official government site, verified Telegram channel/post with nothing bad,
    or a popular website the VM found harmless."""
    if d.get("kind") == "gov":
        return True
    if d.get("kind") == "telegram":
        return bool(d.get("verified")) and d.get("verdict") == "LOW_RISK"
    return d.get("verdict") == "LOW_RISK" and bool(PRED.popular.get(_reg(d.get("url", ""))))


def _reg(url: str) -> str:
    from src.predictor import registered_domain
    from urllib.parse import urlparse as _u
    return registered_domain((_u(url).hostname or "").lower())


def settle(r: dict, deep: list[dict]) -> dict:
    """If the ONLY reason for suspicion was 'medium score + contains a link' and every link turned out to be
    trusted, the message is fine."""
    all_trusted = bool(deep) and len(deep) == len(r["urls"]) and all(trusted_link(d) for d in deep)
    if all_trusted and (r.get("link_only_suspicion") or not r.get("hard_signal")):
        # the text only LOOKS like an ad, but every link goes to a verified channel / official or popular site and
        # nothing asks for codes, personal data, app files or bots -> harmless
        return {**r, "verdict": SAFE, "reasons": ["all links were checked and are trusted (verified channel / official / popular site)"]}
    return r


def link_lines(d: dict, whose: str = "", indent: str = "") -> list[str]:
    """How one checked link is shown in every reply (direct messages, screenshots, chat protection)."""
    url = d.get("url", "")
    kind = d.get("kind")
    if kind == "gov":
        return [f"{indent}🏛 <code>{esc(url[:70])}</code>{whose} — <b>official government website</b> ({esc(d['gov'])}), trusted"]
    if kind == "tg_bot":
        return [f"{indent}🤖 <code>{esc(url[:70])}</code>{whose} — opens a Telegram bot (@{esc(d.get('name') or '')}); "
                "never share codes, phone number or card data with bots"]
    if kind == "tg_invite":
        return [f"{indent}🔒 <code>{esc(url[:70])}</code>{whose} — private invite link, I can't look inside; join only if you trust the sender"]
    if kind and kind.startswith("tg_"):
        return [f"{indent}🔗 <code>{esc(url[:70])}</code>{whose} — Telegram link"]
    if kind == "telegram":
        what = {"post": "Telegram post", "user_or_group": "Telegram account / group"}.get(d.get("tg_kind"), "Telegram channel")
        head = f"{indent}📢 <b>{what}</b> <code>{esc(url[:70])}</code>{whose}"
        if d.get("error"):
            return [head, f"{indent}   could not open it: {esc(d['error'][:80])}"]
        info = " · ".join(x for x in [f"“{esc(d['title'][:50])}”" if d.get("title") else "",
                                      "✔️ verified" if d.get("verified") else "",
                                      f"{esc(d['subscribers'])} subscribers" if d.get("subscribers") else ""] if x)
        out = [head] + ([f"{indent}   {info}"] if info else [])
        if d.get("posts_checked"):
            fp = d["flagged_posts"]
            out.append(f"{indent}   checked {d['posts_checked']} post(s): " + (f"<b>{len(fp)} look like spam/scam</b>" if fp else "no spam/scam found"))
            for p in fp[:3]:
                out.append(f"{indent}   {ICON.get(p['verdict'], '⚠️')} post {esc(p['id'])}: <i>{esc(p['text'][:90])}</i>")
        elif d.get("tg_kind") != "user_or_group":
            out.append(f"{indent}   no public posts to check")
        if d.get("links"):
            out.append(f"{indent}   links inside the posts:")
            for item in d["links"]:
                out += link_lines(item["result"], indent=indent + "     ")
        out.append(f"{indent}   verdict: {ICON.get(d.get('verdict'), '')} {d.get('verdict')}")
        return out
    # normal website opened in the VM
    out = [f"{indent}🧪 <b>Sandbox VM opened</b> <code>{esc(url[:70])}</code>{whose}"]
    if d.get("dns_failed"):
        return out + [f"{indent}   this domain does not exist (typo, taken down, or unreadable text)"]
    if "error" in d:
        return out + [f"{indent}   could not open it: {esc(str(d['error'])[:80])}"]
    if d.get("final_url") and d["final_url"] != url:
        out.append(f"{indent}   ↪ ends at <code>{esc(d['final_url'][:70])}</code>")
    if d.get("title"):
        out.append(f"{indent}   page title: “{esc(html.unescape(d['title'])[:60])}”")
    for f in [f for f in d.get("findings", []) if f["score"] > 0][:4]:
        out.append(f"{indent}   • {esc(f['finding'])}")
    out.append(f"{indent}   verdict: {ICON.get(d.get('verdict'), '')} {d.get('verdict')}")
    return out


async def deep_check_urls(urls: list[dict]) -> list[dict]:
    """Text messages: open every link inside the VM."""
    return [l["result"] for l in await vm_check_links([u["url"] for u in urls])]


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
                     (f" — ℹ️ {esc(u['note'])}" if u.get("note") else
                      f" — {esc('; '.join(u['flags'][:3]))}" if u["flags"] else ""))
    if r["reasons"]:
        lines += ["", "<b>Why:</b>"] + [f"• {esc(x)}" for x in r["reasons"][:6]]
    for d in deep:
        lines += [""] + link_lines(d)
    lines += ["", f"💡 {ADVICE[v]}"]
    return "\n".join(lines)


def human_size(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n >= 1024 * 1024 else f"{max(n // 1024, 1)} KB"


def render_file_result(name: str, r: dict) -> str:
    if "error" in r:
        return f"❗ Could not analyse <b>{esc(name)}</b>: {esc(r['error'])}. Please try again."
    v = r["verdict"]
    info = r.get("info", {})
    lines = [f"{ICON.get(v, '')} <b>{TITLE.get(v, v)}</b>  (risk score {r['score']})",
             f"📄 <code>{esc(name)}</code> — {esc(info.get('type', '?')).upper()}, {human_size(info.get('size', 0))}",
             f"🔒 checked: {esc(r.get('mode', '?'))}"]
    if info.get("package"):
        lines.append(f"📦 package <code>{esc(info['package'])}</code> “{esc(info.get('app_name') or '')}”")
    if r["findings"]:
        lines += ["", "<b>Findings:</b>"] + [f"• {esc(f['finding'])}" for f in r["findings"][:10]]
    elif v != "UNCHECKED":
        lines += ["", "No dangerous behaviour found by static analysis."]
    if info.get("sha256"):
        lines += ["", f"<code>sha256 {info['sha256'][:32]}…</code>"]
    lines += ["", "💡 " + (ADVICE[DANGEROUS] if v == DANGEROUS else ADVICE[SUSPICIOUS] if v == SUSPICIOUS else
                          "I couldn't look inside this file. If you don't trust the sender, don't open it." if v == "UNCHECKED" else
                          "Low risk does not mean 100% safe — only install apps from Google Play / official sites.")]
    return "\n".join(lines)


# ---------------------------------------------------------------- handlers
async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 I check Telegram messages for <b>spam, scams, phishing links and malicious files</b>.\n\n"
        "• <b>Forward</b> me a suspicious message or paste its text\n"
        "• Send me a <b>file</b> (.apk, .exe, .zip, .pdf …) — I open it only inside an isolated virtual machine\n"
        "• Send a <b>screenshot of a chat</b> — I read it and tell you if the person is a scammer\n"
        "• Reply to a message with /report spam or /report ham to help improve the AI\n"
        "• <b>Protect all your chats:</b> Settings → Telegram Business → Chatbots → add me. "
        "I'll warn you here (only you see it) when someone sends you a scam\n"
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
        wait = await reply(msg, "🔎 checking the link(s) inside the sandbox VM…")
    deep = await deep_check_urls(r["urls"])
    r = settle(r, deep)
    out = render_text_result(r, deep)
    if wait:
        await edit(wait, out)
    else:
        await reply(msg, out)


async def with_retry(make_call, tries: int = 3):
    """Telegram's API sometimes drops a connection; retry instead of failing the whole check."""
    for attempt in range(1, tries + 1):
        try:
            return await make_call()
        except RetryAfter as e:
            await asyncio.sleep(float(getattr(e.retry_after, "total_seconds", lambda: e.retry_after)()) + 0.5)
        except NetworkError:  # includes TimedOut
            if attempt == tries:
                raise
            await asyncio.sleep(1.5 * attempt)


async def reply(msg, text: str):
    if getattr(msg, "business_connection_id", None):     # never write into the user's private chats
        log.warning("refused to reply inside a business chat")
        return None
    return await with_retry(lambda: msg.reply_text(text, parse_mode=ParseMode.HTML, disable_web_page_preview=True))


async def edit(wait, text: str):
    if wait is None:
        return None
    return await with_retry(lambda: wait.edit_text(text, parse_mode=ParseMode.HTML, disable_web_page_preview=True))


# Words in file names / captions used to lure people into installing malware
LURE_WORDS = ("cheat", "hack", "vzlom", "взлом", "crack", "keygen", "activator", "активатор", "mod menu", "modmenu",
              "aimbot", "wallhack", "inject", "bypass", "unlock", "free premium", "premium free", "bepul", "бесплатно",
              "uc ", "_uc_", "uc-", "brutal", "mod apk", "hileli", "hile", "patched", "unlimited")
EXEC_EXT = (".apk", ".xapk", ".apks", ".exe", ".msi", ".scr", ".bat", ".cmd", ".js", ".jar", ".vbs", ".ps1", ".lnk", ".hta")
ARCHIVE_EXT = (".zip", ".rar", ".7z")
DOC_LIKE = ("pdf", "jpg", "jpeg", "png", "doc", "docx", "mp4", "txt", "xlsx")


def lure_findings(name: str, caption: str) -> list[dict]:
    """Signals from the file NAME and the CAPTION (work even when the file itself can't be downloaded)."""
    out = []
    low_name = name.lower()
    hits = sorted({w.strip(" _-") for w in LURE_WORDS if w in low_name})
    if hits and low_name.endswith(EXEC_EXT + ARCHIVE_EXT):
        out.append({"score": 3, "finding": f"file name advertises {', '.join(hits)} — cheats/cracks are a common way to spread malware"})
    if caption:
        low_cap = caption.lower()
        cap_hits = sorted({w.strip(" _-") for w in LURE_WORDS if w in low_cap})
        if cap_hits:
            out.append({"score": 2, "finding": f"caption promotes {', '.join(cap_hits[:4])}"})
        t = PRED.analyze_text(caption)
        if t["verdict"] != SAFE:
            out.append({"score": 2 if t["verdict"] == SUSPICIOUS else 3,
                        "finding": f"caption text looks like spam/scam ({t['spam_prob']:.0%} by our AI model)"})
    return out


def metadata_report(doc, caption: str) -> dict:
    """Verdict for files we cannot download (Telegram bots may only download files up to 20 MB)."""
    name = doc.file_name or "file"
    low = name.lower()
    mime = (doc.mime_type or "").lower()
    findings = []
    is_apk = low.endswith((".apk", ".xapk", ".apks")) or "android.package-archive" in mime
    if is_apk or low.endswith(EXEC_EXT):
        findings.append({"score": 2, "finding": "this is an installable program — only install apps from Google Play / official sites"})
    parts = low.split(".")
    if len(parts) >= 3 and parts[-2] in DOC_LIKE and low.endswith(EXEC_EXT):
        findings.append({"score": 4, "finding": f"double extension '{name}' hides that this is a program"})
    if low.endswith(ARCHIVE_EXT):
        findings.append({"score": 1, "finding": "archive — files inside could not be checked"})
    findings += lure_findings(name, caption)
    score = sum(f["score"] for f in findings)
    verdict = DANGEROUS if score >= 5 else SUSPICIOUS if score >= 2 else "UNCHECKED"
    return {"verdict": verdict, "score": score, "findings": sorted(findings, key=lambda f: -f["score"]),
            "info": {"name": name, "size": doc.file_size or 0, "type": "apk" if is_apk else (parts[-1] if len(parts) > 1 else "?")},
            "mode": "file name + caption only (file is over Telegram's 20 MB bot limit, so it was not downloaded)"}


async def on_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    doc = msg.document
    name = doc.file_name or "file"
    caption = message_text(msg)

    if doc.file_size and doc.file_size > MAX_TG_FILE:
        await reply(msg, render_file_result(name, metadata_report(doc, caption)))
        return
    if (doc.mime_type or "").startswith("image/") and name.lower().endswith((".png", ".jpg", ".jpeg", ".webp")) \
            and (doc.file_size or 0) <= MAX_IMAGE:
        try:
            f = await with_retry(lambda: doc.get_file(read_timeout=60))
            data = bytes(await with_retry(lambda: f.download_as_bytearray(read_timeout=120, connect_timeout=30)))
        except NetworkError:
            await reply(msg, "⚠️ Telegram was too slow sending me the picture. Please send it again.")
            return
        await check_screenshot(msg, data)
        return
    if not await asyncio.to_thread(SANDBOX.available):
        await reply(msg, "⚠️ Sandbox VM is offline, so I won't touch this file. Admin: run sandbox/vm/start_vm.sh")
        return

    wait = await reply(msg, f"⬇️ downloading <code>{esc(name)}</code> from Telegram…")
    try:  # stays in memory, never written to the host disk
        f = await with_retry(lambda: doc.get_file(read_timeout=60))
        data = bytes(await with_retry(lambda: f.download_as_bytearray(read_timeout=180, connect_timeout=30)))
    except NetworkError:
        await edit(wait, f"⚠️ Telegram was too slow sending me <code>{esc(name)}</code>. Please forward it again.")
        return

    await edit(wait, f"🧪 analysing <code>{esc(name)}</code> inside the sandbox VM…")
    try:
        r = await asyncio.to_thread(SANDBOX.analyze_file, data, name)
        del data                                           # the file is not kept: free its memory right away
        release_memory()
    except Exception as e:
        r = {"error": f"sandbox did not answer ({type(e).__name__})"}
    if "error" not in r:  # add name/caption signals the static analyzer can't see
        extra = lure_findings(name, caption)
        cap = PRED.analyze_text(caption) if caption else None
        for res in (await deep_check_urls(cap["urls"]) if cap and cap["urls"] else []):
            top = "; ".join(f["finding"] for f in res.get("findings", []) if f["score"] > 0)[:120]
            if res.get("verdict") in (DANGEROUS, SUSPICIOUS):
                extra.append({"score": 6 if res["verdict"] == DANGEROUS else 3,
                              "finding": f"caption link opened in the VM: {res.get('url', '')[:50]} — {top}"})
        r["findings"] = sorted(r["findings"] + extra, key=lambda f: -f["score"])
        r["score"] += sum(f["score"] for f in extra)
        r["verdict"] = DANGEROUS if r["score"] >= 6 else SUSPICIOUS if r["score"] >= 3 else "LOW_RISK"
    await edit(wait, render_file_result(name, r))


# ------------------------------------------------------------------ screenshots
MAX_IMAGE = 10 * 1024 * 1024
BOT_NAMES = {"spam detector"}           # filled with this bot's real name/username at start-up


def analyze_chat_image(ocr: dict) -> dict:
    return analyze_chat(parse_chat(ocr), PRED)


def render_chat_result(r: dict) -> str:
    chat, v = r["chat"], r["verdict"]
    if not chat["messages"]:
        return "🖼 I couldn't read any chat messages in this picture. Send a clearer screenshot of the conversation."
    title = {SAFE: "No scam signs found in this chat", SUSPICIOUS: "Suspicious chat", DANGEROUS: "Likely SCAM — stop replying"}[v]
    if r.get("own_only"):
        title = "These are your own messages — nothing here is a scam against you"
    lines = [f"{ICON[v]} <b>{title}</b>" + ("" if r.get("own_only") else f"  (risk score {r['score']})")]
    for note in r.get("notes", []):
        lines.append(f"⚠️ note: {esc(note)}")
    if chat.get("contact"):
        lines.append(f"👤 chat with: <b>{esc(chat['contact'])}</b>")
    if r["kind"] and v != SAFE:
        lines += ["", f"🕵️ {esc(SCAM_EXPLAIN[r['kind']])}"]
    if r["findings"]:
        lines += ["", "<b>Red flags:</b>"] + [f"• {esc(f['finding'])}" for f in r["findings"][:8]]
    for l in r.get("links", []):
        res = l.get("result") or {}
        url = l.get("checked_url") or l["url"]
        whose = " (a link you sent)" if l.get("side") == "you" else ""
        lines.append("")
        if l.get("ocr_fixed"):
            lines.append(f"ℹ️ the picture showed <code>{esc(l['url'][:60])}</code> — that domain doesn't exist, "
                         f"so it was a reading error; I checked the real link instead")
        lines += link_lines({**res, "url": url}, whose)
    if r.get("own_only"):
        lines += ["", "<b>What I read:</b>"] + [f"🧑 you: <i>{esc(m['text'][:140])}</i>" for m in chat["messages"][:8]]
        return "\n".join(lines + ["", "💡 I only judge messages written by other people. Links you sent were still opened in the sandbox VM."])
    kind_txt = {"group": "group chat", "saved": "Saved Messages", "dm": "private chat"}[chat["chat_type"]]
    lines.append(f"\n🤖 highest AI spam score of a message: <code>{bar(r['spam_prob'])}</code> {r['spam_prob']:.0%}  ({kind_txt})")
    lines += ["", "<b>What I read</b>" + ("" if chat["side_method"] != "unknown" else " (couldn't tell who wrote what)") + ":"]
    for m in chat["messages"][:10]:
        who = "🧑 you" if m["side"] == "you" else f"👤 {esc(m['sender'])}" if m.get("sender") else "👤 them"
        lines.append(f"{who}: <i>{esc(m['text'][:140])}</i>")
    if len(chat["messages"]) > 10:
        lines.append(f"… and {len(chat['messages']) - 10} more")
    lines += ["", "💡 " + (
        "Don't send money, codes or personal data, don't move to WhatsApp/other apps. Block and report the account." if v == DANGEROUS else
        "Be careful with strangers: never share codes, card data or send money." if v == SUSPICIOUS else
        "Nothing suspicious found — but stay careful with people you don't know.")]
    return "\n".join(lines)


ENABLE_OCR = os.environ.get("ENABLE_OCR", "1") != "0"   # off on 512 MB free servers (OCR needs ~500 MB)


async def check_screenshot(msg, data: bytes):
    if not ENABLE_OCR:
        await reply(msg, "🖼 Screenshot checking is switched off on this free server (not enough memory).\n\n"
                         "Forward me the message itself, or paste its text or link — I'll check that.")
        return
    if not await asyncio.to_thread(SANDBOX.available):
        await reply(msg, "⚠️ Sandbox VM is offline, so I won't open this picture. Admin: run sandbox/vm/start_vm.sh")
        return
    wait = await reply(msg, "🔎 reading the screenshot inside the sandbox VM…")
    debug_dir = os.environ.get("DEBUG_SAVE_DIR")   # optional: keep received screenshots locally to debug OCR
    if debug_dir:
        try:
            d = pathlib.Path(debug_dir); d.mkdir(parents=True, exist_ok=True)
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            (d / f"{stamp}.img").write_bytes(data)
        except OSError:
            pass
    try:
        ocr = await asyncio.to_thread(SANDBOX.analyze_image, data)
        del data                                           # the picture is not kept: free its memory right away
        release_memory()
    except Exception as e:
        ocr = {"error": type(e).__name__}
    if "error" in ocr:
        await edit(wait, f"❗ Could not read this picture ({esc(str(ocr['error'])[:80])}). Please send it again.")
        return
    chat = parse_chat(ocr)
    contact = (chat.get("contact") or "").translate(LOOKALIKE).lower().strip()
    reports = [m for m in chat["messages"] if is_bot_report(m["text"])]
    if contact in BOT_NAMES or (reports and len(reports) * 2 >= len([m for m in chat["messages"] if m["side"] == "them"])):
        await edit(wait, "🙂 This is a screenshot of <b>our own chat</b> — the text in it is my earlier report, not a message "
                         "from a scammer.\n\nTo check something, send me a screenshot of the <b>other</b> chat, or forward "
                         "the suspicious message / file / link directly.")
        return
    urls = chat_urls(chat)
    links = []
    if urls:
        await edit(wait, f"🧪 found {len(urls)} link(s) in the screenshot — opening them inside the sandbox VM…")
        links = await vm_check_links(urls, from_ocr=True)
        for l in links:                       # use the corrected link everywhere if OCR misread it
            if l.get("ocr_fixed"):
                for m in chat["messages"]:
                    m["text"] = m["text"].replace(l["url"], l["checked_url"])
    r = add_link_checks(analyze_chat(chat, PRED), links)
    if debug_dir:
        try:
            (pathlib.Path(debug_dir) / f"{stamp}.ocr.json").write_text(json.dumps(ocr, ensure_ascii=False))
        except OSError:
            pass
    log.info("screenshot verdict=%s score=%d msgs=%d sides=%s", r["verdict"], r["score"], len(r["chat"]["messages"]), r["chat"]["side_method"])
    await edit(wait, render_chat_result(r))


async def on_photo(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    photo = msg.photo[-1]                       # largest resolution Telegram offers
    if photo.file_size and photo.file_size > MAX_IMAGE:
        await reply(msg, "⚠️ This picture is too large. Please send a normal screenshot.")
        return
    try:
        f = await with_retry(lambda: photo.get_file(read_timeout=60))
        data = bytes(await with_retry(lambda: f.download_as_bytearray(read_timeout=120, connect_timeout=30)))
    except NetworkError:
        await reply(msg, "⚠️ Telegram was too slow sending me the picture. Please send it again.")
        return
    await check_screenshot(msg, data)
    if message_text(msg):                       # caption, e.g. "is this a scam?" — check links in it too
        t = PRED.analyze_text(message_text(msg))
        if t["urls"] or t["verdict"] != SAFE:
            await reply(msg, render_text_result(t, await deep_check_urls(t["urls"])))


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
    log.error("handler error: %s", ctx.error, exc_info=ctx.error)
    if not (isinstance(update, Update) and update.effective_message):
        return
    if update.business_message or update.edited_business_message or update.effective_message.business_connection_id:
        return                                            # errors from chat monitoring are never shown in the chat
    if isinstance(ctx.error, TimedOut):
        text = "⏳ Telegram took too long to respond. Please forward the message again."
    elif isinstance(ctx.error, NetworkError):
        text = "📡 Connection problem between me and Telegram. Please forward the message again in a moment."
    else:
        text = "😕 Something went wrong while checking this. Please try again."
    try:
        await with_retry(lambda: update.effective_message.reply_text(text))
    except Exception:
        pass


def main():
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        sys.exit("Set TELEGRAM_BOT_TOKEN in .env (get one from @BotFather)")
    log.info("sandbox mode=%s available=%s", SANDBOX.mode, SANDBOX.available())
    async def ocr_self_test():
        if not ENABLE_OCR:
            return
        def run():
            import io as _io
            from PIL import Image, ImageDraw
            img = Image.new("RGB", (720, 900), (24, 37, 51))      # chat-like picture (a thin strip is not realistic)
            d = ImageDraw.Draw(img)
            for i, t in enumerate(["Salom! Ertaga darsga kelasanmi?", "Privet, kak dela?", "12:30 self test"]):
                d.rectangle((40, 80 + i * 200, 600, 160 + i * 200), fill=(43, 82, 120))
                d.text((60, 110 + i * 200), t, fill="white")
            buf = _io.BytesIO(); img.save(buf, "PNG")
            return SANDBOX.analyze_image(buf.getvalue())
        r = await asyncio.to_thread(run)
        if "error" in r:
            log.error("OCR self-test FAILED: %s", r["error"])
        else:
            log.info("OCR self-test OK (%d lines read)", len(r.get("lines", [])))

    async def post_init(application):
        application.bot_data["ocr_test"] = asyncio.get_running_loop().create_task(ocr_self_test())
        me = await application.bot.get_me()
        BOT_NAMES.update({(me.first_name or "").lower(), (me.username or "").lower(), "@" + (me.username or "").lower()})
        await application.bot.set_my_commands([
            ("start", "how to use the bot"),
            ("about", "how it works + model accuracy"),
            ("report", "reply to a message: /report spam or /report ham"),
            ("protection", "status of chat protection (Chat Automation)"),
        ])

    app = (Application.builder().token(token).concurrent_updates(True).post_init(post_init)
           .connect_timeout(20).read_timeout(30).write_timeout(30).pool_timeout(20)
           .get_updates_read_timeout(40).get_updates_connect_timeout(20)
           .build())
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", start))
    app.add_handler(CommandHandler("about", about))
    app.add_handler(CommandHandler("report", report))
    direct = filters.UpdateType.MESSAGE                   # only messages sent TO the bot, never Chat Automation updates
    app.add_handler(MessageHandler(direct & filters.PHOTO, on_photo))
    app.add_handler(MessageHandler(direct & filters.Document.ALL, on_file))
    app.add_handler(MessageHandler(direct & (filters.TEXT | filters.CAPTION) & ~filters.COMMAND, on_text))
    business.register(app, sys.modules[__name__])        # Chat Automation: watch your chats, alert only you
    app.add_error_handler(on_error)
    base = (os.environ.get("WEBHOOK_URL") or os.environ.get("RENDER_EXTERNAL_URL") or "").rstrip("/")
    if base:
        # cloud: Telegram pushes updates to https://<server>/<secret path>; the secret token header proves they come
        # from Telegram. A sleeping free server is woken up by this request.
        import hashlib
        # Telegram allows only A-Z a-z 0-9 _ - in the secret; platform-generated secrets may contain + / =,
        # so the secret actually used is a hex hash of it
        secret = hashlib.sha256((os.environ.get("WEBHOOK_SECRET", "") + token).encode()).hexdigest()[:48]
        path = "tg-" + hashlib.sha256(("path" + token).encode()).hexdigest()[:24]
        port = int(os.environ.get("PORT", "8080"))
        log.info("webhook mode on port %d (OCR %s)", port, "on" if ENABLE_OCR else "off")
        app.run_webhook(listen="0.0.0.0", port=port, url_path=path, webhook_url=f"{base}/{path}",
                        secret_token=secret, allowed_updates=Update.ALL_TYPES)
    else:
        log.info("bot is running (polling) — press Ctrl+C to stop")
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
