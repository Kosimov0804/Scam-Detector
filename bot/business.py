"""
Chat Automation mode (Telegram Business bots).

When you add this bot in Telegram -> Settings -> Telegram Business -> Chatbots
(Chat Automation), Telegram forwards to the bot the messages of your private chats.

What this module does
  * checks every message the OTHER person sends: text (our model + rules), links
    (opened in the sandbox VM), files (static analysis in the VM), pictures (OCR in
    the VM), plus conversation patterns over the last messages of that chat
    ("wrong number" opener, fake identity, move to WhatsApp, asks for codes ...)
  * your own messages are only remembered as context, never judged
  * it NEVER writes into your chats. Alerts go only to YOUR private chat with the
    bot, with buttons: delete the message (if you granted that right), mark safe,
    mark scam (both saved as new training data)
  * safe messages produce no alert at all

State (connection ids, your chat id) is kept in .business_state.json (git-ignored).
Message history is kept in memory only (last 12 messages per chat).
"""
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
        text = ("🛡 <b>Chat protection is ON.</b>\n\nI now check messages that <b>other people</b> send you in your "
                "private chats: texts, links (opened in my sandbox VM), files and pictures.\n\n"
                "• I never write in your chats — alerts appear <b>only here</b>, visible only to you.\n"
                "• Safe messages: you hear nothing from me.\n"
                "• Your own messages are never judged.")
        if not c["can_delete"]:
            text += ("\n\nℹ️ To let me delete scam messages when you press 🗑, allow "
                     "<i>“Delete received messages”</i> in Telegram Business → Chatbots → this bot.")
    else:
        text = "⏸ <b>Chat protection is OFF</b> (the bot was disconnected from your chats)."
    await ctx.bot.send_message(c["user_chat_id"], text, parse_mode=ParseMode.HTML)


async def on_business_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.business_message or update.edited_business_message
    if msg is None or not msg.business_connection_id:
        return
    conn = await _connection(ctx.bot, msg.business_connection_id)
    if not conn or not conn["enabled"]:
        return
    chat = msg.chat
    key = (msg.business_connection_id, chat.id)
    text = core.message_text(msg)
    from_owner = bool(msg.from_user and msg.from_user.id == conn["user_id"])
    if update.business_message:          # edits replace nothing in the history, they are just re-checked
        HISTORY[key].append({"side": "you" if from_owner else "them", "sender": None, "text": text or "[media]"})
    if from_owner:
        return                            # never judge your own messages

    verdict, reasons, vm_lines = SAFE, [], []

    def raise_to(v):
        nonlocal verdict
        if RANK.get(v, 0) > RANK[verdict]:
            verdict = v

    # 1) the message text + every link in it (links are opened in the VM)
    if text:
        r = core.PRED.analyze_text(text)
        raise_to(r["verdict"])
        reasons += r["reasons"]
        for res in await core.deep_check_urls(r["urls"]) if r["urls"] else []:
            v = res.get("verdict")
            if v in (SUSPICIOUS, DANGEROUS):
                raise_to(v)
            top = "; ".join(f["finding"] for f in res.get("findings", []) if f["score"] > 0)[:160]
            title = html.unescape(res.get("title") or "")[:60]
            vm_lines.append(f"🧪 VM opened <code>{core.esc(res.get('url', '')[:60])}</code> → {core.ICON.get(v, '')} {v}"
                            + (f" · “{core.esc(title)}”" if title else "") + (f"\n   {core.esc(top)}" if top else ""))

    # 2) a file (static analysis in the VM; >20 MB: judged by name + caption)
    if msg.document:
        doc = msg.document
        name = doc.file_name or "file"
        if doc.file_size and doc.file_size > core.MAX_TG_FILE:
            fr = core.metadata_report(doc, text)
        else:
            try:
                f = await core.with_retry(lambda: doc.get_file(read_timeout=60))
                data = bytes(await core.with_retry(lambda: f.download_as_bytearray(read_timeout=180, connect_timeout=30)))
                import asyncio
                fr = await asyncio.to_thread(core.SANDBOX.analyze_file, data, name)
            except Exception as e:  # noqa: BLE001
                fr = {"verdict": SUSPICIOUS, "findings": [{"score": 0, "finding": f"could not download/check it ({type(e).__name__})"}]}
        fv = {"LOW_RISK": SAFE, "UNCHECKED": SUSPICIOUS if name.lower().endswith(core.EXEC_EXT) else SAFE}.get(fr.get("verdict"), fr.get("verdict", SAFE))
        raise_to(fv)
        if fv != SAFE:
            reasons.append(f"file <{name}>: " + "; ".join(x["finding"] for x in fr.get("findings", [])[:3]))

    # 3) a picture: read its text in the VM (scam pictures often carry the text/QR instead of the message)
    if msg.photo:
        try:
            ph = msg.photo[-1]
            f = await core.with_retry(lambda: ph.get_file(read_timeout=60))
            data = bytes(await core.with_retry(lambda: f.download_as_bytearray(read_timeout=120, connect_timeout=30)))
            import asyncio
            ocr = await asyncio.to_thread(core.SANDBOX.analyze_image, data)
            pic_text = " ".join(l["text"] for l in ocr.get("lines", []))
            if len(pic_text.split()) >= 4:
                pr = core.PRED.analyze_text(pic_text)
                if pr["verdict"] != SAFE:
                    raise_to(pr["verdict"])
                    reasons += ["text in the picture: " + x for x in pr["reasons"][:2]]
        except Exception as e:  # noqa: BLE001
            log.info("picture not checked: %s", e)

    # 4) conversation patterns over the recent history of THIS chat
    contact = " ".join(x for x in (chat.first_name, chat.last_name) if x) or chat.title or ""
    hist = {"contact": contact, "chat_type": "dm", "messages": list(HISTORY[key])}
    pf, kind = core.chat_findings(hist)
    pscore = sum(f["score"] for f in pf)
    if pscore >= 4 and (key, kind) not in PATTERN_ALERTED:   # an opener alone ("are you X?") is not enough
        raise_to(DANGEROUS if pscore >= 6 else SUSPICIOUS)
        reasons += [f["finding"] for f in pf]
        if kind:
            reasons.insert(0, core.SCAM_EXPLAIN[kind])
        PATTERN_ALERTED.add((key, kind))

    if verdict == SAFE:
        return
    await _alert(ctx, conn, msg, contact, text, verdict, reasons, vm_lines)


async def _alert(ctx, conn, msg, contact, text, verdict, reasons, vm_lines):
    aid = secrets.token_hex(4)
    PENDING[aid] = {"conn_id": msg.business_connection_id, "chat_id": msg.chat.id, "message_id": msg.message_id,
                    "text": text, "owner": conn["user_id"], "contact": contact}
    while len(PENDING) > 500:
        PENDING.popitem(last=False)
    who = core.esc(contact) + (f" (@{core.esc(msg.chat.username)})" if msg.chat.username else "")
    head = "⛔ <b>Likely SCAM</b>" if verdict == DANGEROUS else "⚠️ <b>Suspicious message</b>"
    excerpt = core.esc((text or "[file / picture]")[:300])
    lines = [f"🛡 {head} in your chat with <b>{who}</b>", "", f"💬 <i>{excerpt}</i>", "", "<b>Why:</b>"]
    seen = set()
    for r in reasons:
        if r not in seen:
            seen.add(r)
            lines.append(f"• {core.esc(r)}")
    lines += [""] + vm_lines if vm_lines else []
    lines += ["", "💡 Don't open links or files from this message, don't share codes or card data, don't send money."]
    buttons = [[InlineKeyboardButton("✅ It's safe", callback_data=f"bz:ok:{aid}"),
                InlineKeyboardButton("🚩 It's a scam", callback_data=f"bz:spam:{aid}")]]
    if conn["can_delete"]:
        buttons.insert(0, [InlineKeyboardButton("🗑 Delete this message", callback_data=f"bz:del:{aid}")])
    await core.with_retry(lambda: ctx.bot.send_message(conn["user_chat_id"], "\n".join(lines)[:4000], parse_mode=ParseMode.HTML,
                                                       disable_web_page_preview=True, reply_markup=InlineKeyboardMarkup(buttons)))
    log.info("business alert verdict=%s reasons=%d", verdict, len(reasons))


def _save_label(item: dict, label: str):
    if not item.get("text"):
        return
    core.REPORTS.parent.mkdir(parents=True, exist_ok=True)
    new = not core.REPORTS.exists()
    with open(core.REPORTS, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["text", "label", "source", "collected_by", "date"])
        w.writerow([item["text"], label, "chat_automation_feedback", "owner", dt.date.today().isoformat()])


async def on_button(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    _, action, aid = q.data.split(":", 2)
    item = PENDING.get(aid)
    if not item or q.from_user.id != item["owner"]:
        await q.answer("This alert expired (the bot was restarted).", show_alert=False)
        return
    note = ""
    if action == "del":
        try:
            await ctx.bot.delete_business_messages(item["conn_id"], [item["message_id"]])
            note = "🗑 Deleted from your chat."
            _save_label(item, "spam")
        except TelegramError as e:
            note = f"Couldn't delete it ({e.message}). Check the bot's rights in Telegram Business → Chatbots."
    elif action == "ok":
        _save_label(item, "ham")
        note = "✅ Marked as safe — thanks, it's saved to improve the model."
    elif action == "spam":
        _save_label(item, "spam")
        note = "🚩 Marked as scam — thanks, it's saved to improve the model."
    await q.answer()
    try:
        await q.edit_message_text(q.message.text_html + f"\n\n<b>{note}</b>", parse_mode=ParseMode.HTML,
                                  disable_web_page_preview=True)
    except TelegramError:
        await ctx.bot.send_message(q.message.chat_id, note)


async def watch_status(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    mine = [c for c in CONNECTIONS.values() if c["user_id"] == update.effective_user.id]
    if not mine:
        text = ("🛡 Chat protection is not connected.\n\nTo turn it on: Telegram → Settings → Telegram Business → "
                "Chatbots → add this bot and choose which chats it may access.")
    else:
        c = mine[-1]
        text = ("🛡 Chat protection is " + ("<b>ON</b>" if c["enabled"] else "<b>OFF</b>") +
                f"\n• read messages: {'yes' if c['can_read'] else 'no'}"
                f"\n• delete scam messages: {'yes' if c['can_delete'] else 'no (enable “Delete received messages”)'}"
                "\n• I never write in your chats; alerts come only here.")
    await update.effective_message.reply_text(text, parse_mode=ParseMode.HTML)


def register(app, core_module):
    global core
    core = core_module
    _load()
    app.add_handler(BusinessConnectionHandler(on_connection))
    app.add_handler(MessageHandler(filters.UpdateType.BUSINESS_MESSAGES, on_business_message))
    app.add_handler(CallbackQueryHandler(on_button, pattern=r"^bz:"))
    app.add_handler(CommandHandler("protection", watch_status, filters=filters.UpdateType.MESSAGE))
