# Deploying the bot to a free server

Two options. **Run the bot in only ONE place at a time.** A bot on your laptop (polling) and a bot on a
server (webhook) use the same token. Starting the laptop version removes the server's webhook.

| | Render free (lite) | Your own server: Oracle Cloud Always Free / any VPS (full) |
|---|---|---|
| Cost | free, no card | free (Oracle asks for a card to verify identity) |
| RAM | 512 MB | 1–24 GB |
| Always on | sleeps after 15 min without traffic; Telegram's next message wakes it (~1 min delay) | yes |
| Text, links, Telegram channels, government allowlist, files, chat protection | ✅ | ✅ |
| Screenshot checking (OCR) | ❌ off (needs ~500 MB more) | ✅ |
| Isolation of files / links | separate short-lived process with hard limits | separate locked-down container |
| Feedback (`/report`, ✅/🚩 buttons) | lost when the service restarts | kept (Docker volume) |

Neither option gets the QEMU virtual machine. Free platforms have no KVM, so isolation is a process or a
container instead of a VM. The cloud machine is disposable and not your own computer.

---

## A) Render (simplest)

1. Push this repository to GitHub (already done: `Kosimov0804/Scam-Detector`).
2. Open **https://render.com/deploy?repo=https://github.com/Kosimov0804/Scam-Detector** and sign in to Render
   with GitHub. Render reads `render.yaml` and proposes the free web service `telegram-spam-detector`.
3. Render asks for **`TELEGRAM_BOT_TOKEN`**. Paste your token from @BotFather there, in Render's form,
   never in the code. The other settings come from `render.yaml`.
4. Click **Apply / Deploy**. The first build takes ~5–10 min.
5. **Stop the bot on your laptop** (Ctrl+C in its terminal). On start the server registers a webhook at
   `https://<name>.onrender.com/tg-…` and Telegram sends messages there.
6. Test: send the bot `/start`. If it slept, the first answer takes ~1 minute.

Logs: Render dashboard → the service → **Logs**. You should see `webhook mode on port …`.

## B) Your own server (full version, always on)

On an Ubuntu server with Docker (`sudo apt install docker.io docker-compose-v2`):

```bash
git clone https://github.com/Kosimov0804/Scam-Detector.git && cd Scam-Detector
cp .env.example .env        # TELEGRAM_BOT_TOKEN=...   SANDBOX_TOKEN=<long random text>
docker compose up -d --build
docker compose logs -f bot
```

The bot polls Telegram, so no domain or HTTPS is needed. The analyzer container is read-only, has no Linux
capabilities, is limited in memory and processes, and isn't reachable from the internet.

## Going back to the laptop

Stop or suspend the cloud service first, then start `bot/bot.py` locally. Polling removes the webhook automatically.

## Settings (environment variables)

| Variable | Meaning |
|---|---|
| `TELEGRAM_BOT_TOKEN` | the bot token (required) |
| `RENDER_EXTERNAL_URL` / `WEBHOOK_URL` | if set, the bot uses a webhook at this address (Render sets it automatically) |
| `WEBHOOK_SECRET` | secret Telegram sends with every update (Render generates it) |
| `SANDBOX_MODE` | `vm` (QEMU VM or sandbox container over HTTP), `process` (isolated processes), `local` (development) |
| `SANDBOX_MEM_MB` | memory limit per analysis process in `process` mode (default 300) |
| `ENABLE_OCR` | `0` switches screenshot checking off |
