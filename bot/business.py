"""
Chat Automation mode (Telegram Business bots).

When you add this bot in Telegram -> Settings -> Telegram Business -> Chatbots
(Chat Automation), Telegram forwards to the bot the messages of your private chats.

What this module does
  * checks every message the OTHER person sends: text (our model + rules), links
    (opened in the sandbox VM), every non-picture file (static analysis in the VM;
    you always get the result), plus conversation patterns over the last messages of
    that chat ("wrong number" opener, fake identity, move to WhatsApp, codes ...)
  * never checks: the chat with this bot (its alerts are trusted), Telegram bots,
    pictures, your own messages
  * ONE card per chat: new findings in the same chat (30 min) update that card
  * your own messages are only remembered as context, never judged
  * it NEVER writes into your chats. Alerts go only to YOUR private chat with the
    bot, with buttons: delete the message (if you granted that right), mark safe,
    mark scam (both saved as new training data)
  * safe messages produce no alert at all

State (connection ids, your chat id) is kept in .business_state.json (git-ignored).
Message history is kept in memory only (last 12 messages per chat).
"""
import asyncio
import collections
import csv
import datetime as dt
import html
import json
import logging
import pathlib
import secrets

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.error import TelegramError
from telegram.ext import (BusinessConnectionHandler, CallbackQueryHandler, CommandHandler, ContextTypes,
                          MessageHandler, filters)

ROOT = pathlib.Path(__file__).resolve().parents[1]
STATE_FILE = ROOT / ".business_state.json"
log = logging.getLogger("business")

core = None                      # the main bot module (helpers, models, sandbox client)
CONNECTIONS: dict[str, dict] = {}
HISTORY: dict[tuple, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=12))
PATTERN_ALERTED: set[tuple] = set()
PENDING: "collections.OrderedDict[str, dict]" = collections.OrderedDict()
SAFE, SUSPICIOUS, DANGEROUS = "SAFE", "SUSPICIOUS", "DANGEROUS"
RANK = {SAFE: 0, "LOW_RISK": 0, SUSPICIOUS: 1, DANGEROUS: 2}


# ----------------------------------------------------------------------------- state
def _load():
    try:
        CONNECTIONS.update(json.loads(STATE_FILE.read_text()))
    except (OSError, ValueError):
        pass


def _save():
    try:
        STATE_FILE.write_text(json.dumps(CONNECTIONS, indent=1))
        STATE_FILE.chmod(0o600)
    except OSError as e:
        log.warning("could not save business state: %s", e)


def _store(bc) -> dict:
    rights = bc.rights
    CONNECTIONS[bc.id] = {
        "user_id": bc.user.id, "user_chat_id": bc.user_chat_id, "enabled": bool(bc.is_enabled),
        "can_reply": bool(rights and rights.can_reply),
        "can_read": bool(rights and rights.can_read_messages),
        "can_delete": bool(rights and rights.can_delete_all_messages),
    }
    _save()
    return CONNECTIONS[bc.id]


async def _connection(bot, conn_id: str) -> dict | None:
    if conn_id in CONNECTIONS:
        return CONNECTIONS[conn_id]
    try:
        return _store(await bot.get_business_connection(conn_id))
    except TelegramError as e:
        log.warning("unknown business connection: %s", e)
        return None


# ----------------------------------------------------------------------------- handlers
async def on_connection(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    c = _store(update.business_connection)
    if c["enabled"]:
        text = ("🛡 <b>Chatlar himoyasi YOQILDI.</b>\n\nEndi shaxsiy chatlaringizda <b>boshqa odamlar</b> yuborgan "
                "xabarlarni tekshiraman: matn, havola va fayllarni.\n\n"
                "• Men chatlaringizga hech narsa yozmayman — ogohlantirishlar <b>faqat shu yerda</b>, faqat sizga keladi.\n"
                "• Xabar xavfsiz bo‘lsa — sizni bezovta qilmayman. Fayllar (rasmlardan tashqari) doim tekshiriladi va natijasini yuboraman.\n"
                "• Sizning o‘z xabarlaringiz tekshirilmaydi.")
        if not c["can_delete"]:
            text += ("\n\nℹ️ 🗑 tugmasi bilan firibgar xabarlarni o‘chirishim uchun Telegram Business → Chat-botlar → "
                     "shu bot sozlamalarida <i>«Qabul qilingan xabarlarni o‘chirish»</i>ga ruxsat bering.")
    else:
        text = "⏸ <b>Chatlar himoyasi O‘CHIRILDI</b> (bot chatlaringizdan uzildi)."
    await ctx.bot.send_message(c["user_chat_id"], text, parse_mode=ParseMode.HTML)


IMAGE_EXT = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".heif", ".tif", ".tiff")
CARD_WINDOW = 30 * 60            # one card per chat; new events within 30 min update it
CARDS: dict[tuple, dict] = {}     # (owner_chat_id, chat_id) -> {"message_id", "time", "events", "aid"}
LOCKS: dict[tuple, asyncio.Lock] = collections.defaultdict(asyncio.Lock)
SEEN: "collections.OrderedDict[tuple, bool]" = collections.OrderedDict()


def _is_image_document(doc) -> bool:
    """Picture sent as a file. A file that only pretends to be a picture (photo.jpg.exe, wrong type) is NOT an image."""
    name = (doc.file_name or "").lower()
    return (doc.mime_type or "").startswith("image/") and name.endswith(IMAGE_EXT)


async def on_business_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.business_message or update.edited_business_message
    if msg is None or not msg.business_connection_id:
        return
    conn = await _connection(ctx.bot, msg.business_connection_id)
    if not conn or not conn["enabled"]:
        return
    chat, sender = msg.chat, msg.from_user
    # (1) + (3): the chat with THIS bot and any Telegram bot are never checked —
    # messages from @<this bot> are our own (trusted) alerts; other bots are not people
    if chat.id == ctx.bot.id or (sender and (sender.is_bot or sender.id == ctx.bot.id)) or msg.via_bot:
        return
    # the same message can arrive twice (two connections, edits): handle each one once per owner
    seen_key = (conn["user_chat_id"], chat.id, msg.message_id, bool(update.edited_business_message))
    if seen_key in SEEN:
        return
    SEEN[seen_key] = True
    while len(SEEN) > 5000:
        SEEN.popitem(last=False)

    key = (conn["user_chat_id"], chat.id)
    text = core.message_text(msg)
    from_owner = bool(sender and sender.id == conn["user_id"])
    if update.business_message:
        HISTORY[key].append({"side": "you" if from_owner else "them", "sender": None, "text": text or "[media]"})
    if from_owner:
        return                            # never judge your own messages

    verdict, reasons, vm_lines, file_line = SAFE, [], [], None
    link_checked = False

    def raise_to(v):
        nonlocal verdict
        if RANK.get(v, 0) > RANK[verdict]:
            verdict = v

    # text + every link in it (links are opened in the VM)
    if text:
        r = core.PRED.analyze_text(text)
        deep = await core.deep_check_urls(r["urls"]) if r["urls"] else []
        r = core.settle(r, deep)
        raise_to(r["verdict"])
        if r["verdict"] != SAFE:
            reasons += r["reasons"]
        for res in deep:
            v = res.get("verdict")
            if v in (SUSPICIOUS, DANGEROUS):
                raise_to(v)
                reasons += [f["finding"] for f in res.get("findings", []) if f.get("score", 0) >= 3][:2]
            link_checked = True
            vm_lines += core.link_lines(res) + [""]

    # (2) every file except pictures is checked in the VM, and you ALWAYS get the result
    if msg.document and not _is_image_document(msg.document):
        doc = msg.document
        name = doc.file_name or "file"
        if doc.file_size and doc.file_size > core.MAX_TG_FILE:
            fr = core.metadata_report(doc, text)
        else:
            try:
                f = await core.with_retry(lambda: doc.get_file(read_timeout=60))
                data = bytes(await core.with_retry(lambda: f.download_as_bytearray(read_timeout=180, connect_timeout=30)))
                fr = await asyncio.to_thread(core.SANDBOX.analyze_file, data, name)
                del data                                   # the file is not kept: free its memory right away
                core.release_memory()
            except Exception as e:  # noqa: BLE001
                fr = {"verdict": "UNCHECKED", "findings": [{"score": 0, "finding": f"could not download/check it ({type(e).__name__})"}]}
        raw = fr.get("verdict", "UNCHECKED")
        fv = {"LOW_RISK": SAFE, "UNCHECKED": SUSPICIOUS if name.lower().endswith(core.EXEC_EXT) else SAFE}.get(raw, raw)
        raise_to(fv)
        found = "; ".join(x["finding"] for x in fr.get("findings", []) if x.get("score", 0) > 0)[:220]
        icon = {SAFE: "✅", SUSPICIOUS: "⚠️", DANGEROUS: "⛔"}[fv]
        status = {SAFE: "xavf topilmadi" if raw == "LOW_RISK" else "ichini ko‘ra olmadim (fayl 20 MB dan katta)",
                  SUSPICIOUS: "shubhali", DANGEROUS: "XAVFLI — ochmang!"}[fv]
        file_line = f"📎 {icon} <code>{core.esc(name)}</code> — <b>{status}</b>"
        file_reasons = [x["finding"] for x in fr.get("findings", []) if x.get("score", 0) > 0]
        if fv != SAFE:
            reasons += file_reasons
    # pictures (photos / image files) are not checked

    # conversation patterns over the recent history of THIS chat
    contact = " ".join(x for x in (chat.first_name, chat.last_name) if x) or chat.title or ""
    hist = {"contact": contact, "chat_type": "dm", "messages": list(HISTORY[key])}
    pf, kind = core.chat_findings(hist)
    pscore = sum(f["score"] for f in pf)
    if pscore >= 4 and (key, kind) not in PATTERN_ALERTED:   # an opener alone ("are you X?") is not enough
        raise_to(DANGEROUS if pscore >= 6 else SUSPICIOUS)
        reasons += [f["finding"] for f in pf]
        if kind:
            reasons.insert(0, "UZ:" + core.FIRIBGARLIK_TURI[kind])
        PATTERN_ALERTED.add((key, kind))

    if verdict == SAFE and not file_line and not link_checked:
        return                            # safe text without links/files: silence
    event = {"time": dt.datetime.now(), "verdict": verdict, "text": text, "message_id": msg.message_id,
             "reasons": list(dict.fromkeys(reasons)), "vm": vm_lines, "file": file_line}
    async with LOCKS[key]:                # one card per chat, updated in order
        await _card(ctx, conn, msg, contact, event)


def _card_text(contact_html: str, events: list[dict]) -> str:
    worst = max(events, key=lambda e: RANK.get(e["verdict"], 0))["verdict"]
    head = {DANGEROUS: "⛔ <b>FIRIBGARLIK!</b>", SUSPICIOUS: "⚠️ <b>Shubhali xabar</b>",
            SAFE: "🔎 <b>Tekshirildi — xavf topilmadi</b>"}[worst]
    flagged = [e for e in events if e["verdict"] != SAFE]
    lines = [f"🛡 {head}", f"👤 Kimdan: <b>{contact_html}</b>"]
    if len(events) > 1:
        lines.append(f"<i>Bu chatda {len(events)} ta holat (eng yangisi tepada) — yangi xabar yubormay, shu xabarni yangilayman</i>")
    last = events[-1]
    lines += ["", f"🕒 {last['time']:%H:%M}" + (f"  💬 <i>{core.esc(last['text'][:280])}</i>" if last["text"] else "")]
    if last["file"]:
        lines.append(last["file"])
    if last["reasons"] and last["verdict"] != SAFE:
        lines += ["", "<b>Nega?</b>"] + [f"• {core.esc(r)}" for r in core.sodda_list(last["reasons"], limit=6)]
    if flagged:
        f = core.uz_flags([r for e in flagged for r in e["reasons"]])
        steps = core.maslahat(worst, havola=f["havola"], fayl=f["fayl"] or bool(last["file"]), kod=f["kod"], bot=f["bot"],
                              pul=f["pul"])
        lines += ["", "<b>Nima qilish kerak?</b>"] + [f"• {core.esc(x)}" for x in steps]
    det = list(last["vm"])
    for e in reversed(events[:-1][-4:]):  # earlier events: one line each
        det.append(f"{core.BELGI.get(e['verdict'], '')} {e['time']:%H:%M} <i>{core.esc((e['text'] or '[fayl]')[:90])}</i>")
    if det:
        lines += ["", core.batafsil(det)]
    return "\n".join(lines)[:4000]


async def _card(ctx, conn, msg, contact, event):
    key = (conn["user_chat_id"], msg.chat.id)
    who = core.esc(contact) + (f" (@{core.esc(msg.chat.username)})" if msg.chat.username else "")
    card = CARDS.get(key)
    now = dt.datetime.now()
    if not card or (now - card["time"]).total_seconds() > CARD_WINDOW:
        card = {"message_id": None, "time": now, "events": [], "aid": secrets.token_hex(4)}
        CARDS[key] = card
    card["events"].append(event)
    card["time"] = now
    flagged = [e for e in card["events"] if e["verdict"] != SAFE]
    PENDING[card["aid"]] = {"conn_id": msg.business_connection_id, "chat_id": msg.chat.id, "owner": conn["user_id"],
                            "message_ids": [e["message_id"] for e in flagged], "texts": [e["text"] for e in flagged if e["text"]]}
    while len(PENDING) > 500:
        PENDING.popitem(last=False)
    buttons = []
    if flagged and conn["can_delete"]:
        n = len(flagged)
        buttons.append([InlineKeyboardButton(f"🗑 {'Xabarni' if n == 1 else f'{n} ta xabarni'} o‘chirish",
                                             callback_data=f"bz:del:{card['aid']}")])
    if flagged:
        buttons.append([InlineKeyboardButton("✅ Xavfsiz", callback_data=f"bz:ok:{card['aid']}"),
                        InlineKeyboardButton("🚩 Firibgarlik", callback_data=f"bz:spam:{card['aid']}")])
    text = _card_text(who, card["events"])
    markup = InlineKeyboardMarkup(buttons) if buttons else None
    if card["message_id"]:
        try:
            await core.with_retry(lambda: ctx.bot.edit_message_text(text, chat_id=conn["user_chat_id"], message_id=card["message_id"],
                                                                     parse_mode=ParseMode.HTML, disable_web_page_preview=True,
                                                                     reply_markup=markup))
            log.info("business card updated (%d events)", len(card["events"]))
            return
        except TelegramError as e:
            if "not modified" in str(e).lower():
                return
            log.info("card edit failed (%s), sending a new one", e)
    sent = await core.with_retry(lambda: ctx.bot.send_message(conn["user_chat_id"], text, parse_mode=ParseMode.HTML,
                                                              disable_web_page_preview=True, reply_markup=markup))
    card["message_id"] = getattr(sent, "message_id", None)
    log.info("business card sent verdict=%s", event["verdict"])


def _save_label(item: dict, label: str):
    texts = item.get("texts") or ([item["text"]] if item.get("text") else [])
    if not texts:
        return
    core.REPORTS.parent.mkdir(parents=True, exist_ok=True)
    new = not core.REPORTS.exists()
    with open(core.REPORTS, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["text", "label", "source", "collected_by", "date"])
        for t in texts:
            w.writerow([t, label, "chat_automation_feedback", "owner", dt.date.today().isoformat()])


async def on_button(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    _, action, aid = q.data.split(":", 2)
    item = PENDING.get(aid)
    if not item or q.from_user.id != item["owner"]:
        await q.answer("Bu ogohlantirish eskirgan (bot qayta ishga tushgan).", show_alert=False)
        return
    note = ""
    if action == "del":
        try:
            await ctx.bot.delete_business_messages(item["conn_id"], item["message_ids"])
            note = "🗑 Chatingizdan o‘chirildi."
            _save_label(item, "spam")
        except TelegramError as e:
            note = "O‘chira olmadim. Telegram Business → Chat-botlar → shu botga «xabarlarni o‘chirish» ruxsatini bering."
    elif action == "ok":
        _save_label(item, "ham")
        note = "✅ Xavfsiz deb belgilandi — rahmat, bu sun’iy intellektni yaxshilashga yordam beradi."
    elif action == "spam":
        _save_label(item, "spam")
        note = "🚩 Firibgarlik deb belgilandi — rahmat, bu sun’iy intellektni yaxshilashga yordam beradi."
    await q.answer()
    try:
        await q.edit_message_text(q.message.text_html + f"\n\n<b>{note}</b>", parse_mode=ParseMode.HTML,
                                  disable_web_page_preview=True)
    except TelegramError:
        await ctx.bot.send_message(q.message.chat_id, note)


async def watch_status(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    mine = [c for c in CONNECTIONS.values() if c["user_id"] == update.effective_user.id]
    if not mine:
        text = ("🛡 Chatlar himoyasi ulanmagan.\n\nYoqish uchun: Telegram → Sozlamalar → Telegram Business → "
                "Chat-botlar → shu botni qo‘shing va qaysi chatlarni ko‘rishi mumkinligini tanlang.")
    else:
        c = mine[-1]
        text = ("🛡 Chatlar himoyasi " + ("<b>YOQILGAN</b>" if c["enabled"] else "<b>O‘CHIQ</b>") +
                f"\n• firibgar xabarlarni o‘chirish: {'mumkin' if c['can_delete'] else 'yo‘q («Qabul qilingan xabarlarni o‘chirish» ruxsatini bering)'}"
                "\n• Men chatlaringizga yozmayman — ogohlantirishlar faqat shu yerga keladi.")
    await update.effective_message.reply_text(text, parse_mode=ParseMode.HTML)


def register(app, core_module):
    global core
    core = core_module
    _load()
    app.add_handler(BusinessConnectionHandler(on_connection))
    app.add_handler(MessageHandler(filters.UpdateType.BUSINESS_MESSAGES, on_business_message))
    app.add_handler(CallbackQueryHandler(on_button, pattern=r"^bz:"))
    app.add_handler(CommandHandler("protection", watch_status, filters=filters.UpdateType.MESSAGE))
