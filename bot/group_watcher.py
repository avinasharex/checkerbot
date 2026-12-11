from __future__ import annotations

import html
import logging
from typing import Any

from hydrogram import Client, enums, filters
from hydrogram.errors import FloodWait, MessageDeleteForbidden, MessageIdInvalid
from hydrogram.handlers import MessageHandler, RawUpdateHandler
from hydrogram.raw import types as raw_types
from hydrogram.types import Message

try:
    from hydrogram.handlers import EditedMessageHandler
except ImportError:
    EditedMessageHandler = None  # type: ignore[assignment,misc]

from checkers.tg_checker import TelegramLinkChecker
from checkers.web_checker import WebURLChecker
from config import Settings
from database.db import Database
from utils.media_utils import extract_media_fingerprint
from utils.tg_helpers import is_group_admin, send_temp_message
from utils.url_utils import (
    classify_telegram_link,
    extract_links_from_message,
    normalize_url,
)

logger = logging.getLogger(__name__)


def _build_full_name(user: object) -> str:
    first = getattr(user, "first_name", "") or ""
    last = getattr(user, "last_name", "") or ""
    full = f"{first} {last}".strip()
    return full or str(getattr(user, "id", "Unknown"))


def register_group_watcher(
    app: Client,
    db: Database,
    settings: Settings,
    tg_checker: TelegramLinkChecker,
    web_checker: WebURLChecker,
) -> None:
    async def watch_group_message(client: Client, message: Message) -> None:
        if message.chat.type not in {enums.ChatType.GROUP, enums.ChatType.SUPERGROUP}:
            return

        chat_id = message.chat.id
        user = message.from_user
        is_anon_group_admin = (
            user is None
            and message.sender_chat is not None
            and message.sender_chat.id == chat_id
        )

        if user is None and not is_anon_group_admin:
            return

        actor_id = user.id if user is not None else chat_id

        # 1. Track member activity for /inac management
        if user is not None:
            await db.touch_user_activity(
                chat_id=chat_id,
                user_id=user.id,
                username=user.username,
                full_name=_build_full_name(user),
                is_bot=bool(user.is_bot),
                increment_messages=1,
            )

        # Skip command messages from duplicate/expired link & media enforcement
        raw_text = message.text or message.caption or ""
        if raw_text.startswith("/"):
            return

        # 2. Extract media fingerprint & normalized URLs
        media_fp = extract_media_fingerprint(message)
        raw_links = extract_links_from_message(message, include_mentions=False)
        normalized_links = list(dict.fromkeys(normalize_url(u) for u in raw_links))

        # 3. Log media & links for /stats, /weekstats, /monthstats
        log_categories: list[str] = []
        if media_fp is not None:
            log_categories.append(media_fp.stat_category)
        if normalized_links:
            log_categories.extend(["link"] * len(normalized_links))
        if log_categories:
            await db.log_media_events(chat_id, actor_id, log_categories)

        if media_fp is None and not normalized_links:
            return

        # 4. Check group moderation toggles & privilege exemptions
        group_cfg = await db.get_group_settings(chat_id)
        is_exempt = (
            is_anon_group_admin
            or (user is not None and bool(user.is_bot))
            or (user is not None and await is_group_admin(client, chat_id, user.id))
            or (user is not None and await db.is_authorized_user(chat_id, user.id))
        )

        # 5. Enforce Duplicate Media Removal
        if (
            group_cfg.dup_media_enabled
            and media_fp is not None
            and media_fp.check_duplicate
            and not is_exempt
        ):
            is_dup = await db.is_duplicate_media(
                chat_id, media_fp.file_unique_id, media_fp.fingerprint
            )
            if is_dup:
                try:
                    await message.delete()
                    await db.log_media_events(chat_id, actor_id, ["dup_blocked"])
                    await send_temp_message(
                        client,
                        chat_id,
                        f"⚠️ Duplicate media removed!\n⏱️ Auto-deleting in {settings.alert_auto_delete_seconds} seconds...",
                        delete_after=settings.alert_auto_delete_seconds,
                    )
                    return
                except (MessageDeleteForbidden, MessageIdInvalid, FloodWait) as exc:
                    logger.warning("Could not delete duplicate media in %s: %s", chat_id, exc)

        # 6. Enforce Duplicate Link Removal
        if group_cfg.dup_link_enabled and normalized_links and not is_exempt:
            has_dup_link = False
            for norm_url in normalized_links:
                if await db.is_duplicate_link(chat_id, norm_url):
                    has_dup_link = True
                    break

            if has_dup_link:
                try:
                    await message.delete()
                    await db.log_media_events(chat_id, actor_id, ["dup_blocked"])
                    await send_temp_message(
                        client,
                        chat_id,
                        f"⚠️ Duplicate link removed!\n⏱️ Auto-deleting in {settings.alert_auto_delete_seconds} seconds...",
                        delete_after=settings.alert_auto_delete_seconds,
                    )
                    return
                except (MessageDeleteForbidden, MessageIdInvalid, FloodWait) as exc:
                    logger.warning("Could not delete duplicate link in %s: %s", chat_id, exc)

        # 7. Enforce Expired / Invalid Link Removal
        if group_cfg.exp_link_enabled and raw_links and not is_exempt:
            for raw_url in raw_links[:5]:
                tg_target = classify_telegram_link(raw_url)
                if tg_target is not None:
                    res = await tg_checker.inspect(tg_target)
                else:
                    res = await web_checker.inspect(raw_url)

                if not res.get("is_valid", False):
                    reason = html.escape(str(res.get("classification") or "Invalid / Expired"))
                    try:
                        await message.delete()
                        await db.log_media_events(chat_id, actor_id, ["exp_blocked"])
                        await send_temp_message(
                            client,
                            chat_id,
                            f"⚠️ Expired or invalid link removed! (<i>{reason}</i>)\n"
                            f"⏱️ Auto-deleting in {settings.alert_auto_delete_seconds} seconds...",
                            delete_after=settings.alert_auto_delete_seconds,
                        )
                        return
                    except (MessageDeleteForbidden, MessageIdInvalid, FloodWait) as exc:
                        logger.warning("Could not delete expired link in %s: %s", chat_id, exc)

        # 8. Persist first-seen valid media & links
        if media_fp is not None and media_fp.check_duplicate:
            is_already_seen = await db.is_duplicate_media(
                chat_id, media_fp.file_unique_id, media_fp.fingerprint
            )
            if not is_already_seen:
                await db.record_seen_media(
                    chat_id=chat_id,
                    file_unique_id=media_fp.file_unique_id,
                    fingerprint=media_fp.fingerprint,
                    user_id=actor_id,
                    message_id=message.id,
                )

        if normalized_links:
            new_links: list[str] = []
            for norm_url in normalized_links:
                if not await db.is_duplicate_link(chat_id, norm_url):
                    new_links.append(norm_url)
            if new_links:
                await db.record_seen_links(
                    chat_id=chat_id,
                    normalized_urls=new_links,
                    user_id=actor_id,
                    message_id=message.id,
                )

    async def watch_raw_reaction(
        _client: Client,
        update: Any,
        users: dict[int, Any],
        _chats: dict[int, Any],
    ) -> None:
        if not isinstance(update, raw_types.UpdateBotMessageReaction):
            return

        peer = getattr(update, "peer", None)
        if isinstance(peer, raw_types.PeerChannel):
            chat_id = int(f"-100{peer.channel_id}")
        elif isinstance(peer, raw_types.PeerChat):
            chat_id = -int(peer.chat_id)
        else:
            return

        actor = getattr(update, "actor", None)
        if not isinstance(actor, raw_types.PeerUser):
            return

        user_id = int(actor.user_id)
        raw_user = users.get(user_id)
        username = getattr(raw_user, "username", None) if raw_user else None
        full_name = _build_full_name(raw_user) if raw_user else str(user_id)
        is_bot = bool(getattr(raw_user, "bot", False)) if raw_user else False

        await db.touch_user_activity(
            chat_id=chat_id,
            user_id=user_id,
            username=username,
            full_name=full_name,
            is_bot=is_bot,
            increment_messages=1,
        )

    app.add_handler(
        MessageHandler(watch_group_message, filters.group & ~filters.service),
        group=1,
    )
    if EditedMessageHandler is not None:
        app.add_handler(
            EditedMessageHandler(watch_group_message, filters.group & ~filters.service),
            group=1,
        )
    app.add_handler(
        RawUpdateHandler(watch_raw_reaction),
        group=1,
    )