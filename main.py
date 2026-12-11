from __future__ import annotations

import asyncio
import logging
import signal
import sys

import aiohttp
from hydrogram import Client, idle

from bot import (
    register_admin_handlers,
    register_general_handlers,
    register_group_watcher,
    register_url_handlers,
)
from checkers import TelegramLinkChecker, WebURLChecker
from config import Settings
from database import Database


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
    )
    logging.getLogger("hydrogram").setLevel(logging.WARNING)


async def _periodic_cache_cleanup(db: Database, interval_seconds: int = 900) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            purged = await db.purge_expired_cache()
            if purged:
                logging.getLogger(__name__).debug("Purged %d expired URL cache entries", purged)
        except Exception as exc:
            logging.getLogger(__name__).warning("Cache cleanup error: %s", exc)


async def run() -> None:
    settings = Settings.load()
    _configure_logging(settings.log_level)
    logger = logging.getLogger("main")

    db = Database(settings.database_path)
    await db.connect()
    logger.info("Connected to SQLite database at %s", settings.database_path)

    bot_client = Client(
        name="tg_guardian_bot",
        api_id=settings.api_id,
        api_hash=settings.api_hash,
        bot_token=settings.bot_token,
        workdir=str(settings.database_path.parent),
    )

    user_client: Client | None = None
    if settings.user_session_string:
        user_client = Client(
            name="tg_guardian_mtproto_user",
            api_id=settings.api_id,
            api_hash=settings.api_hash,
            session_string=settings.user_session_string,
            no_updates=True,
            in_memory=True,
        )

    tg_http_session = aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=settings.request_timeout_seconds)
    )
    web_checker = WebURLChecker(settings=settings, db=db)
    tg_checker = TelegramLinkChecker(
        settings=settings,
        db=db,
        session=tg_http_session,
        user_client=user_client,
    )

    register_general_handlers(bot_client, db, settings)
    register_admin_handlers(bot_client, db, settings)
    register_url_handlers(bot_client, settings, tg_checker, web_checker)
    register_group_watcher(bot_client, db, settings, tg_checker, web_checker)

    cleanup_task = asyncio.create_task(_periodic_cache_cleanup(db))

    try:
        if user_client is not None:
            await user_client.start()
            logger.info("Optional MTProto user session started for deep Telegram link inspection")

        await bot_client.start()
        me = await bot_client.get_me()
        logger.info("Bot started successfully as @%s (ID: %s)", me.username, me.id)

        await idle()
    finally:
        logger.info("Shutting down services...")
        cleanup_task.cancel()
        if bot_client.is_connected:
            await bot_client.stop()
        if user_client is not None and user_client.is_connected:
            await user_client.stop()
        await tg_http_session.close()
        await web_checker.close()
        await db.close()
        logger.info("Shutdown complete.")


def main() -> None:
    if sys.platform != "win32":
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, lambda: None)
    try:
        asyncio.run(run())
    except (KeyboardInterrupt, SystemExit):
        pass


if __name__ == "__main__":
    main()