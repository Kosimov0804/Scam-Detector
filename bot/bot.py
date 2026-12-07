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
from src.uz import BELGI, FIRIBGARLIK_TURI, SARLAVHA, XAVFSIZ_MASLAHAT, maslahat, sodda, sodda_list  # noqa: E402
from src.uz import _flags as uz_flags, chek_javobi  # noqa: E402
from src.receipt import check_receipt, without_receipt  # noqa: E402
from src.chat_screenshot import (LOOKALIKE, SCAM_EXPLAIN, add_link_checks, analyze_chat, chat_urls,  # noqa: E402
                                 is_bot_chat_header, is_bot_report, ocr_fixed_url, parse_chat)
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
            lv = item["result"].get("verdict", "LOW_RISK")
            # a news / official channel linking to a popular or government site: page heuristics alone ("suspicious")
            # don't make the channel bad — only a clearly dangerous result does
            if lv == SUSPICIOUS and (item["result"].get("kind") == "gov" or PRED.popular.get(_reg(item["url"]))):
                item["result"]["verdict"] = lv = "LOW_RISK"
            worst = max(worst, lv, key=lambda v: RANKV.get(v, 0))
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


XULOSA = {"LOW_RISK": "✅ xavf topilmadi", SAFE: "✅ xavf topilmadi", SUSPICIOUS: "⚠️ shubhali", DANGEROUS: "⛔ xavfli",
          "UNCHECKED": "❔ tekshirib bo‘lmadi"}
MODE_UZ = {"virtual machine": "alohida virtual mashinada (sizning qurilmangizga xavfsiz)",
           "isolated process on the server": "serverda alohida himoyalangan joyda",
           "isolated container": "alohida himoyalangan konteynerda",
           "local (development)": "sinov rejimida"}


def batafsil(lines: list[str]) -> str:
    """Technical details in a collapsed block: one tap opens it, ordinary readers are not overwhelmed."""
    lines = [l for l in lines if l]
    if not lines:
        return ""
    return "<blockquote expandable>🔎 <b>Batafsil</b>\n" + "\n".join(lines) + "</blockquote>"


def link_lines(d: dict, whose: str = "", indent: str = "") -> list[str]:
    """How one checked link is shown (inside the Batafsil block) — simple Uzbek."""
    url = d.get("url", "")
    kind = d.get("kind")
    u = f"<code>{esc(url[:70])}</code>{whose}"
    if kind == "gov":
        return [f"{indent}🏛 {u} — rasmiy davlat sayti, ishonchli"]
    if kind == "tg_bot":
        return [f"{indent}🤖 {u} — Telegram bot (@{esc(d.get('name') or '')}). Botga telefon raqam, kod yoki karta ma’lumotini bermang"]
    if kind == "tg_invite":
        return [f"{indent}🔒 {u} — yopiq guruh/kanalga taklif. Ichini ko‘ra olmadim; faqat yuboruvchiga ishonsangiz qo‘shiling"]
    if kind and kind.startswith("tg_"):
        return [f"{indent}🔗 {u} — Telegram havolasi"]
    if kind == "telegram":
        what = {"post": "Telegram post", "user_or_group": "Telegram akkaunt / guruh"}.get(d.get("tg_kind"), "Telegram kanal")
        out = [f"{indent}📢 {what}: {u}"]
        if d.get("error"):
            return out + [f"{indent}   ochib bo‘lmadi"]
        info = " · ".join(x for x in [f"«{esc(d['title'][:50])}»" if d.get("title") else "",
                                      "✔️ Telegram tasdiqlagan" if d.get("verified") else "",
                                      f"{esc(d['subscribers'])} obunachi" if d.get("subscribers") else ""] if x)
        if info:
            out.append(f"{indent}   {info}")
        if d.get("posts_checked"):
            fp = d["flagged_posts"]
            out.append(f"{indent}   {d['posts_checked']} ta post tekshirildi: " +
                       (f"<b>{len(fp)} tasi firibgarlikka o‘xshaydi</b>" if fp else "firibgarlik topilmadi"))
            for p in fp[:3]:
                out.append(f"{indent}   {XULOSA.get(p['verdict'], '⚠️')[:2]} <i>{esc(p['text'][:90])}</i>")
        elif d.get("tg_kind") != "user_or_group":
            out.append(f"{indent}   ochiq postlar yo‘q")
        if d.get("links"):
            out.append(f"{indent}   postlardagi havolalar:")
            for item in d["links"]:
                out += link_lines(item["result"], indent=indent + "     ")
        out.append(f"{indent}   xulosa: {XULOSA.get(d.get('verdict'), d.get('verdict'))}")
        return out
    out = [f"{indent}🌐 {u} — xavfsiz muhitda ochib ko‘rildi"]
    if d.get("dns_failed"):
        return out + [f"{indent}   bunday sayt mavjud emas (xato yozilgan yoki allaqachon yopilgan)"]
    if "error" in d:
        return out + [f"{indent}   saytni ochib bo‘lmadi"]
    if d.get("final_url") and d["final_url"] != url:
        out.append(f"{indent}   ↪ aslida bu yerga olib boradi: <code>{esc(d['final_url'][:70])}</code>")
    if d.get("title"):
        out.append(f"{indent}   sahifa nomi: «{esc(html.unescape(d['title'])[:60])}»")
    for f in [f for f in d.get("findings", []) if f["score"] > 0][:4]:
        out.append(f"{indent}   • {esc(sodda(f['finding']))}")
    out.append(f"{indent}   xulosa: {XULOSA.get(d.get('verdict'), d.get('verdict'))}")
    return out


def link_reasons(deep: list[dict]) -> list[str]:
    """English reasons from the checked links (turned into Uzbek by sodda later)."""
    out = []
    for d in deep:
        if d.get("verdict") not in (SUSPICIOUS, DANGEROUS):
            continue
        if d.get("kind") == "telegram":
            out += [f["finding"] for f in d.get("findings", []) if f.get("score", 0) > 0]
        else:
            top = "; ".join(f["finding"] for f in d.get("findings", []) if f.get("score", 0) > 0)
            if top:
                out.append(f"sandbox VM opened {d.get('url', '')}: {top}")
    return out


def _block(title: str, items: list[str]) -> list[str]:
    return ["", f"<b>{title}</b>"] + [f"• {esc(x)}" for x in items] if items else []


def render_text_result(r: dict, deep: list[dict]) -> str:
    v = r["verdict"]
    for d in deep:
        if "verdict" in d:
            v = merge_verdict(v, d["verdict"])
    reasons = list(r["reasons"]) + link_reasons(deep)
    lines = [SARLAVHA[v]]
    if v == SAFE:
        lines += ["", f"💡 {XAVFSIZ_MASLAHAT}"]
    else:
        lines += _block("Nega?", sodda_list(reasons))
        fl = uz_flags(reasons)
        lines += _block("Nima qilish kerak?", maslahat(v, havola=bool(r["urls"]), fayl=bool(r.get("risky_files")) or fl["fayl"],
                                                         kod=fl["kod"] or bool(r.get("asks_data")),
                                                         bot=bool(r.get("bots")), pul=fl["pul"]))
    det = [f"🤖 Sun’iy intellekt (faqat matn uslubi bo‘yicha): xabar {r['spam_prob']:.0%} firibgarlikka o‘xshaydi"]
    for d in deep:
        det += [""] + link_lines(d)
    lines += ["", batafsil(det)]
    return "\n".join(lines)


def human_size(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n >= 1024 * 1024 else f"{max(n // 1024, 1)} KB"


def render_file_result(name: str, r: dict) -> str:
    if "error" in r:
        return f"❗ «{esc(name)}» faylini tekshira olmadim. Iltimos, qaytadan yuboring."
    v = {"LOW_RISK": "LOW_RISK"}.get(r["verdict"], r["verdict"])
    info = r.get("info", {})
    lines = [SARLAVHA.get(v, v), f"📄 <code>{esc(name)}</code> · {human_size(info.get('size', 0))}"]
    if v in (SUSPICIOUS, DANGEROUS):
        lines += _block("Nega?", sodda_list([f["finding"] for f in r["findings"]], limit=6))
        lines += _block("Nima qilish kerak?", maslahat(v, fayl=True))
    elif v == "UNCHECKED":
        lines += ["", "Fayl juda katta (20 MB dan ortiq) — Telegram botlarga uni yuklab olishga ruxsat bermaydi.",
                  "💡 Yuboruvchiga ishonmasangiz — ochmang."]
    else:
        lines += ["", "Faylda xavfli narsa topilmadi.",
                  "💡 Bu 100% xavfsiz degani emas: ilovalarni faqat Google Play yoki rasmiy saytdan o‘rnating."]
    mode = r.get("mode", "")
    det = [f"🔒 Qayerda tekshirildi: {MODE_UZ.get(mode, 'faqat fayl nomi va izohi bo‘yicha (fayl yuklab olinmadi)')}"]
    if info.get("package"):
        det.append(f"📦 Ilova: <code>{esc(info['package'])}</code> «{esc(info.get('app_name') or '')}»")
    if v in ("LOW_RISK", "UNCHECKED") and r["findings"]:
        det += [f"• {esc(x)}" for x in sodda_list([f["finding"] for f in r["findings"]])]
    det.append(f"Xavf balli: {r.get('score', 0)}")
    if info.get("sha256"):
        det.append(f"<code>sha256 {info['sha256'][:32]}…</code>")
    lines += ["", batafsil(det)]
    return "\n".join(lines)


async def deep_check_urls(urls: list[dict]) -> list[dict]:
    """Text messages: open every link inside the VM."""
    return [l["result"] for l in await vm_check_links([u["url"] for u in urls])]


def merge_verdict(v: str, sandbox_verdict: str) -> str:
    sv = {"LOW_RISK": SAFE}.get(sandbox_verdict, sandbox_verdict)
    return sv if sv in ORDER and ORDER[sv] > ORDER[v] else v


# ---------------------------------------------------------------- handlers
async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 Assalomu alaykum! Men Telegramdagi <b>firibgarlik, spam, soxta havola va virusli fayllarni</b> tekshiraman.\n\n"
        "Menga yuboring:\n"
        "• <b>shubhali xabarni</b> — forward qiling yoki matnini yozing;\n"
        "• <b>faylni</b> (.apk, .exe, .zip, .pdf …) — uni xavfsiz joyda ochib tekshiraman;\n"
        "• <b>havolani</b> — saytni xavfsiz joyda ochib ko‘raman;\n"
        "• <b>chat skrinshotini</b> — suhbatdosh firibgarmi, aytaman;\n"
        "• <b>to‘lov chekini</b> (Click, Payme …) — soxtalik belgilarini qidiraman.\n\n"
        "🛡 <b>Barcha chatlaringizni himoya qilish:</b> Sozlamalar → Telegram Business → Chat-botlar → meni qo‘shing. "
        "Kimdir sizga firibgarlik xabari yuborsa, shu yerda ogohlantiraman (buni faqat siz ko‘rasiz).\n\n"
        "ℹ️ /about — bot qanday ishlaydi", parse_mode=ParseMode.HTML)


async def about(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    t, u = PRED.text_meta["test_report"], PRED.url_meta["test_report"]
    sb = "ishlayapti ✅" if await asyncio.to_thread(SANDBOX.available) else "o‘chiq ❌"
    await update.message.reply_text(
        "<b>Bot qanday ishlaydi?</b>\n\n"
        f"1️⃣ <b>Xabarlar</b> — o‘zimiz yaratgan va o‘rgatgan sun’iy intellekt (neyron tarmoq) tekshiradi. "
        f"Sinovda {t['accuracy']:.0%} aniqlik, oddiy xabarlarni noto‘g‘ri belgilash atigi {t['fpr']:.1%}.\n"
        f"2️⃣ <b>Havolalar</b> — alohida neyron tarmoq + saytni xavfsiz joyda ochib ko‘rish. Aniqlik {u['accuracy']:.0%}.\n"
        "3️⃣ <b>Fayllar va skrinshotlar</b> — alohida, himoyalangan joyda ochiladi; qurilmangizga zarar yetmaydi. "
        f"Holati: {sb}\n\n"
        "🏛 Rasmiy davlat saytlari (my.gov.uz, soliq.uz …) ishonchli deb belgilanadi.\n\n"
        "IUT, Sun’iy intellekt kursi loyihasi (2026).",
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
        wait = await reply(msg, "🔎 Havolani xavfsiz joyda ochib tekshiryapman…")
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
            await reply(msg, "⚠️ Telegram rasmni juda sekin yubordi. Iltimos, qaytadan yuboring.")
            return
        await check_screenshot(msg, data)
        return
    if not await asyncio.to_thread(SANDBOX.available):
        await reply(msg, "⚠️ Tekshirish xizmati hozir ishlamayapti, shuning uchun faylni ochmadim. Birozdan so‘ng qayta urinib ko‘ring.")
        return

    wait = await reply(msg, f"⬇️ <code>{esc(name)}</code> faylini olyapman…")
    try:  # stays in memory, never written to the host disk
        f = await with_retry(lambda: doc.get_file(read_timeout=60))
        data = bytes(await with_retry(lambda: f.download_as_bytearray(read_timeout=180, connect_timeout=30)))
    except NetworkError:
        await edit(wait, f"⚠️ Telegram <code>{esc(name)}</code> faylini juda sekin yubordi. Iltimos, qaytadan yuboring.")
        return

    await edit(wait, f"🧪 <code>{esc(name)}</code> faylini xavfsiz joyda tekshiryapman…")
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
        return "🖼 Bu rasmda chat xabarlarini o‘qiy olmadim. Suhbatning aniqroq skrinshotini yuboring."
    title = {SAFE: "✅ <b>Bu suhbatda firibgarlik belgilari topilmadi</b>",
             SUSPICIOUS: "⚠️ <b>Shubhali suhbat — ehtiyot bo‘ling!</b>",
             DANGEROUS: "⛔ <b>Bu firibgar! Javob yozishni to‘xtating</b>"}[v]
    if r.get("own_only"):
        title = "✅ <b>Bular sizning o‘z xabarlaringiz — bu yerda sizga qarshi firibgarlik yo‘q</b>"
    lines = [title]
    if chat.get("contact"):
        lines.append(f"👤 Suhbatdosh: <b>{esc(chat['contact'])}</b>")
    for note in r.get("notes", []):
        lines.append(f"⚠️ {esc(sodda(note))}")
    if not r.get("own_only"):
        if r["kind"] and v != SAFE:
            lines += ["", f"🕵️ {esc(FIRIBGARLIK_TURI[r['kind']])}"]
        if v != SAFE:
            lines += _block("Nega?", sodda_list([f["finding"] for f in r["findings"]], limit=7))
            fl = uz_flags([f["finding"] for f in r["findings"]])
            lines += _block("Nima qilish kerak?", maslahat(
                v, havola=fl["havola"], kod=fl["kod"], pul=bool(r["kind"]) or fl["pul"], bot=fl["bot"], fayl=fl["fayl"]))
        else:
            lines += ["", "💡 Notanish odamlar bilan baribir ehtiyot bo‘ling: kod, karta ma’lumoti va pul bermang."]
    else:
        lines += ["", "💡 Men faqat boshqa odamlar yozgan xabarlarni tekshiraman. Siz yuborgan havolalar ham ochib ko‘rildi."]
    det = []
    for l in r.get("links", []):
        res = l.get("result") or {}
        url = l.get("checked_url") or l["url"]
        if l.get("ocr_fixed"):
            det.append(f"ℹ️ Rasmda <code>{esc(l['url'][:60])}</code> deb ko‘rindi — bunday sayt yo‘q, demak noto‘g‘ri "
                       f"o‘qilgan; to‘g‘ri havolani tekshirdim")
        det += link_lines({**res, "url": url}, " (siz yuborgan)" if l.get("side") == "you" else "") + [""]
    if not r.get("own_only"):
        det.append(f"🤖 Sun’iy intellekt: eng shubhali xabar {r['spam_prob']:.0%} firibgarlikka o‘xshaydi")
    det.append("O‘qilgan xabarlar:" + (" (kim yozganini aniqlay olmadim)" if chat["side_method"] == "unknown" else ""))
    for m in chat["messages"][:10]:
        who = "🧑 siz" if m["side"] == "you" else f"👤 {esc(m['sender'])}" if m.get("sender") else "👤 suhbatdosh"
        det.append(f"{who}: <i>{esc(m['text'][:120])}</i>")
    if len(chat["messages"]) > 10:
        det.append(f"… yana {len(chat['messages']) - 10} ta")
    lines += ["", batafsil(det)]
    return "\n".join(lines)


def sent_time(msg) -> dt.datetime:
    """When the picture was first sent: for a forwarded message the time of the original one."""
    origin = getattr(msg, "forward_origin", None)
    return min(d for d in (msg.date, getattr(origin, "date", None)) if d)


def render_screenshot(r: dict, receipt: dict | None) -> str:
    """A screenshot may be a chat, a payment receipt, or a chat with a receipt in it."""
    if not receipt:
        return render_chat_result(r)
    chat_bad = r["verdict"] != SAFE
    if receipt["verdict"] == "NO_SIGNS":
        return render_chat_result(r) if chat_bad else chek_javobi(receipt)
    return chek_javobi(receipt) + ("\n\n" + render_chat_result(r) if chat_bad else "")


ENABLE_OCR = os.environ.get("ENABLE_OCR", "1") != "0"   # off on 512 MB free servers (OCR needs ~500 MB)


async def check_screenshot(msg, data: bytes):
    if not ENABLE_OCR:
        await reply(msg, "🖼 Bu serverda skrinshot tekshirish o‘chirilgan.\n\n"
                         "Xabarning o‘zini forward qiling yoki matnini/havolasini yozing — tekshiraman.")
        return
    if not await asyncio.to_thread(SANDBOX.available):
        await reply(msg, "⚠️ Tekshirish xizmati hozir ishlamayapti. Birozdan so‘ng qayta yuboring.")
        return
    wait = await reply(msg, "🔎 Skrinshotni o‘qiyapman…")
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
        await edit(wait, "❗ Bu rasmni o‘qiy olmadim. Iltimos, qaytadan yuboring.")
        return
    receipt = check_receipt(ocr, sent_time(msg))
    chat = parse_chat(without_receipt(ocr, receipt) if receipt else ocr)
    contact = (chat.get("contact") or "").translate(LOOKALIKE).lower().strip()
    reports = [m for m in chat["messages"] if is_bot_report(m["text"])]
    if contact in BOT_NAMES or is_bot_chat_header(ocr, BOT_NAMES) or (reports and len(reports) * 2 >= len([m for m in chat["messages"] if m["side"] == "them"])):
        await edit(wait, "🙂 Bu <b>ikkimizning chatimiz</b> skrinshoti — undagi matn mening avvalgi javobim, firibgar xabari emas.\n\n"
                         "Tekshirish uchun <b>boshqa</b> suhbatning skrinshotini yuboring yoki shubhali xabar/fayl/havolani "
                         "to‘g‘ridan-to‘g‘ri forward qiling.")
        return
    urls = chat_urls(chat)
    links = []
    if urls:
        await edit(wait, f"🧪 Skrinshotda {len(urls)} ta havola topdim — ularni xavfsiz joyda ochib tekshiryapman…")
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
    log.info("screenshot verdict=%s score=%d msgs=%d sides=%s receipt=%s", r["verdict"], r["score"], len(r["chat"]["messages"]),
             r["chat"]["side_method"], receipt and receipt["verdict"])
    await edit(wait, render_screenshot(r, receipt))


async def on_photo(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    photo = msg.photo[-1]                       # largest resolution Telegram offers
    if photo.file_size and photo.file_size > MAX_IMAGE:
        await reply(msg, "⚠️ Rasm juda katta. Oddiy skrinshot yuboring.")
        return
    try:
        f = await with_retry(lambda: photo.get_file(read_timeout=60))
        data = bytes(await with_retry(lambda: f.download_as_bytearray(read_timeout=120, connect_timeout=30)))
    except NetworkError:
        await reply(msg, "⚠️ Telegram rasmni juda sekin yubordi. Iltimos, qaytadan yuboring.")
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
        await msg.reply_text("Xabarga javob (reply) qilib yozing:  /report spam  (firibgarlik) yoki  /report ham  (oddiy xabar)")
        return
    text = message_text(target)
    if not text:
        await msg.reply_text("Bu xabarda matn yo‘q.")
        return
    REPORTS.parent.mkdir(parents=True, exist_ok=True)
    new = not REPORTS.exists()
    with open(REPORTS, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["text", "label", "source", "collected_by", "date"])
        w.writerow([text, "spam" if label in ("spam", "scam") else "ham", "telegram_bot_report",
                    f"user{update.effective_user.id % 100000}", dt.date.today().isoformat()])
    await msg.reply_text("🙏 Rahmat! Saqlandi — keyingi o‘qitishda sun’iy intellektni yaxshilash uchun ishlatiladi.")


async def on_error(update, ctx: ContextTypes.DEFAULT_TYPE):
    log.error("handler error: %s", ctx.error, exc_info=ctx.error)
    if not (isinstance(update, Update) and update.effective_message):
        return
    if update.business_message or update.edited_business_message or update.effective_message.business_connection_id:
        return                                            # errors from chat monitoring are never shown in the chat
    if isinstance(ctx.error, TimedOut):
        text = "⏳ Telegram uzoq javob bermadi. Iltimos, xabarni qaytadan yuboring."
    elif isinstance(ctx.error, NetworkError):
        text = "📡 Telegram bilan aloqada muammo. Birozdan so‘ng qaytadan yuboring."
    else:
        text = "😕 Tekshirishda xatolik yuz berdi. Iltimos, qaytadan urinib ko‘ring."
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
            ("start", "botdan qanday foydalanish"),
            ("about", "bot qanday ishlaydi"),
            ("report", "xabarga javob qilib: /report spam yoki /report ham"),
            ("protection", "chatlar himoyasi holati"),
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
