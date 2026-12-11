# All-in-One Telegram URL, Media Checker & Group Management Bot

A modular, production-ready Telegram bot built with Python 3.11+, `asyncio`, Hydrogram (Pyrogram fork), `aiohttp`, `BeautifulSoup4`, and `aiosqlite`.

## Quick Start

1. Copy `.env.example` to `.env` and fill in `BOT_TOKEN`, `API_ID`, and `API_HASH`:
   ```bash
   cp .env.example .env
   ```
2. Install dependencies and start the bot:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   python main.py
   ```
3. Or run with Docker Compose:
   ```bash
   docker compose up -d --build
   ```

## BotFather Group Privacy Note
To allow the bot to track member activity and auto-delete duplicate media/links in groups, disable Group Privacy in `@BotFather` (`/setprivacy` -> `Disable`) and grant the bot **Delete Messages** and **Ban Users** permissions.
