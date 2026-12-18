from __future__ import annotations

import asyncio
import html
import logging
import random
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from hydrogram import Client, enums
from hydrogram.errors import (
    ChannelPrivate,
    ChatAdminRequired,
    FloodWait,
    MessageDeleteForbidden,
    MessageIdInvalid,
    UserNotParticipant,
)
from hydrogram.types import Message

logger = logging.getLogger(__name__)
T = TypeVar("T")

_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()


def _track_task(task: asyncio.Task[Any]) -> None:
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)


async def run_with_floodwait(
    coro_factory: Callable[[], Awaitable[T]],
    max_retries: int = 3,
) -> T:
    """Execute a Telegram API call and sleep required FloodWait seconds + jitter if throttled."""
    attempt = 0
    while True:
        try:
            return await coro_factory()
        except FloodWait as exc:
            attempt += 1
            if attempt > max_retries:
                raise
            wait_seconds = float(exc.value) + random.uniform(0.5, 1.5)
            logger.warning(
                "FloodWait triggered: sleeping %.2fs (attempt %d/%d)",
                wait_seconds,
                attempt,
                max_retries,
            )
            await asyncio.sleep(wait_seconds)


async def _delayed_delete(message: Message, delay: int) -> None:
    try:
        await asyncio.sleep(delay)
        await message.delete()
    except (MessageDeleteForbidden, MessageIdInvalid, ChannelPrivate):
        pass
    except FloodWait as exc:
        await asyncio.sleep(float(exc.value) + 0.5)
        try:
            await message.delete()
        except Exception:
            pass
    except Exception as exc:
        logger.debug("Auto-delete skipped for message %s: %s", getattr(message, "id", "?"), exc)


async def send_temp_message(
    client: Client,
    chat_id: int,
    text: str,
    delete_after: int = 5,
    reply_to_message_id: int | None = None,
) -> Message | None:
    """Send an HTML alert message and schedule non-blocking self-destruction after `delete_after` seconds."""
    sent: Message | None = None
    try:
        sent = await run_with_floodwait(
            lambda: client.send_message(
                chat_id=chat_id,
                text=text,
                parse_mode=enums.ParseMode.HTML,
                reply_to_message_id=reply_to_message_id,
                disable_web_page_preview=True,
            )
        )
    except Exception:
        if reply_to_message_id is not None:
            try:
                sent = await run_with_floodwait(
                    lambda: client.send_message(
                        chat_id=chat_id,
                        text=text,
                        parse_mode=enums.ParseMode.HTML,
                        disable_web_page_preview=True,
                    )
                )
            except Exception as exc:
                logger.warning("Failed to send temporary alert in chat %s: %s", chat_id, exc)
                return None
        else:
            logger.warning("Failed to send temporary alert in chat %s", chat_id)
            return None

    task = asyncio.create_task(_delayed_delete(sent, delete_after))
    _track_task(task)
    return sent


async def is_group_admin(client: Client, chat_id: int, user_id: int) -> bool:
    """Verify via Telegram API whether `user_id` is an Administrator or Creator of `chat_id`."""
    try:
        member = await client.get_chat_member(chat_id, user_id)
        return member.status in {
            enums.ChatMemberStatus.ADMINISTRATOR,
            enums.ChatMemberStatus.OWNER,
        }
    except (UserNotParticipant, ChannelPrivate, ChatAdminRequired):
        return False
    except Exception as exc:
        logger.debug("Admin check failed for user %s in chat %s: %s", user_id, chat_id, exc)
        return False


async def get_bot_admin_privileges(client: Client, chat_id: int) -> tuple[bool, bool, bool]:
    """Return (is_admin, can_delete_messages, can_restrict_members) for the bot itself."""
    try:
        me = await client.get_me()
        member = await client.get_chat_member(chat_id, me.id)
        if member.status == enums.ChatMemberStatus.OWNER:
            return True, True, True
        if member.status != enums.ChatMemberStatus.ADMINISTRATOR or member.privileges is None:
            return False, False, False
        priv = member.privileges
        return True, bool(priv.can_delete_messages), bool(priv.can_restrict_members)
    except Exception as exc:
        logger.debug("Bot privilege check failed in chat %s: %s", chat_id, exc)
        return False, False, False


async def ensure_admin_and_bot_perms(
    client: Client,
    message: Message,
    delete_after: int = 5,
    require_delete: bool = False,
    require_restrict: bool = False,
) -> bool:
    """Guard group admin commands and validate required bot privileges with auto-deleting errors."""
    if message.chat.type not in {enums.ChatType.GROUP, enums.ChatType.SUPERGROUP}:
        await send_temp_message(
            client,
            message.chat.id,
            "⚠️ This command can only be used inside a group.",
            delete_after=delete_after,
        )
        return False

    is_anon_group_admin = (
        message.from_user is None
        and message.sender_chat is not None
        and message.sender_chat.id == message.chat.id
    )

    if not is_anon_group_admin:
        if message.from_user is None:
            await send_temp_message(
                client,
                message.chat.id,
                "⛔ Admin only command.",
                delete_after=delete_after,
            )
            return False

        caller_is_admin = await is_group_admin(client, message.chat.id, message.from_user.id)
        if not caller_is_admin:
            await send_temp_message(
                client,
                message.chat.id,
                "⛔ Admin only command.",
                delete_after=delete_after,
            )
            return False

    if require_delete or require_restrict:
        bot_is_admin, can_delete, can_restrict = await get_bot_admin_privileges(
            client, message.chat.id
        )
        if not bot_is_admin:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Please promote me to Group Administrator first.",
                delete_after=delete_after,
            )
            return False
        if require_delete and not can_delete:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Missing bot permission: please grant me 'Delete Messages'.",
                delete_after=delete_after,
            )
            return False
        if require_restrict and not can_restrict:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Missing bot permission: please grant me 'Ban Users' (Restrict Members).",
                delete_after=delete_after,
            )
            return False

    return True


def format_user_mention(user_id: int, full_name: str, username: str | None = None) -> str:
    safe_name = html.escape(full_name or str(user_id))
    if username:
        return f'<a href="tg://user?id={user_id}">{safe_name}</a> (@{html.escape(username)})'
    return f'<a href="tg://user?id={user_id}">{safe_name}</a>'