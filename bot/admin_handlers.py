from __future__ import annotations

import asyncio
import html
import logging
import math
import time

from hydrogram import Client, enums, filters
from hydrogram.errors import FloodWait, UserAdminInvalid
from hydrogram.handlers import CallbackQueryHandler, MessageHandler
from hydrogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from config import Settings
from database.db import Database, InactiveUserRecord
from utils.tg_helpers import (
    ensure_admin_and_bot_perms,
    format_user_mention,
    is_group_admin,
    run_with_floodwait,
    send_temp_message,
)

logger = logging.getLogger(__name__)

INAC_PAGE_SIZE = 30
WARN_BATCH_SIZE = 8


async def _get_group_admin_ids(client: Client, chat_id: int) -> set[int]:
    admin_ids: set[int] = set()
    try:
        async for member in client.get_chat_members(
            chat_id, filter=enums.ChatMembersFilter.ADMINISTRATORS
        ):
            if member.user is not None:
                admin_ids.add(member.user.id)
    except Exception as exc:
        logger.debug("Failed listing chat administrators in %s: %s", chat_id, exc)
    return admin_ids


def _render_inactive_page(
    users: list[InactiveUserRecord], days: int, page: int
) -> tuple[str, InlineKeyboardMarkup | None]:
    total = len(users)
    total_pages = max(1, math.ceil(total / INAC_PAGE_SIZE))
    page = max(0, min(page, total_pages - 1))
    start = page * INAC_PAGE_SIZE
    end = min(start + INAC_PAGE_SIZE, total)
    slice_users = users[start:end]
    now = int(time.time())

    lines = [
        f"💤 <b>Inactive Members (≥ {days} days)</b>",
        f"Showing <b>{start + 1}–{end}</b> of <b>{total}</b> tracked members (Page {page + 1}/{total_pages}):",
        "",
    ]

    for idx, rec in enumerate(slice_users, start=start + 1):
        inactive_days = max(days, (now - rec.last_seen_at) // 86400)
        uname = f"@{html.escape(rec.username)}" if rec.username else f"<code>{rec.user_id}</code>"
        name = html.escape(rec.full_name)
        lines.append(f"{idx}. {name} ({uname}) — <b>{inactive_days}d</b> ago")

    if total_pages <= 1:
        return "\n".join(lines), None

    nav_buttons: list[InlineKeyboardButton] = []
    if page > 0:
        nav_buttons.append(
            InlineKeyboardButton("⬅️ Prev", callback_data=f"inac_page:{days}:{page - 1}")
        )
    if page < total_pages - 1:
        nav_buttons.append(
            InlineKeyboardButton("Next ➡️", callback_data=f"inac_page:{days}:{page + 1}")
        )

    return "\n".join(lines), InlineKeyboardMarkup([nav_buttons])


def register_admin_handlers(app: Client, db: Database, settings: Settings) -> None:
    async def dupmed_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client,
            message,
            delete_after=settings.alert_auto_delete_seconds,
            require_delete=True,
        ):
            return
        enabled = await db.toggle_dup_media(message.chat.id)
        status = "✅ ON" if enabled else "❌ OFF"
        await message.reply_text(
            f"🖼️ <b>Duplicate Media Removal:</b> {status}",
            parse_mode=enums.ParseMode.HTML,
        )

    async def duplink_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client,
            message,
            delete_after=settings.alert_auto_delete_seconds,
            require_delete=True,
        ):
            return
        enabled = await db.toggle_dup_link(message.chat.id)
        status = "✅ ON" if enabled else "❌ OFF"
        await message.reply_text(
            f"🔗 <b>Duplicate Link Removal:</b> {status}",
            parse_mode=enums.ParseMode.HTML,
        )

    async def explink_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client,
            message,
            delete_after=settings.alert_auto_delete_seconds,
            require_delete=True,
        ):
            return
        enabled = await db.toggle_exp_link(message.chat.id)
        status = "✅ ON" if enabled else "❌ OFF"
        await message.reply_text(
            f"⏳ <b>Expired / Invalid Link Removal:</b> {status}",
            parse_mode=enums.ParseMode.HTML,
        )

    async def alldup_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client,
            message,
            delete_after=settings.alert_auto_delete_seconds,
            require_delete=True,
        ):
            return
        enabled = await db.toggle_all_dup(message.chat.id)
        status = "✅ ON" if enabled else "❌ OFF"
        await message.reply_text(
            f"🛡️ <b>All Auto-Filters (Duplicate Media, Duplicate Links &amp; Expired Links):</b> {status}",
            parse_mode=enums.ParseMode.HTML,
        )

    async def auth_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client, message, delete_after=settings.alert_auto_delete_seconds
        ):
            return
        target = message.reply_to_message.from_user if message.reply_to_message else None
        if target is None or target.is_bot:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Reply to a member's message with <code>/auth</code> to exempt them from link/media filters.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return
        assert message.from_user is not None
        await db.authorize_user(message.chat.id, target.id, message.from_user.id)
        await message.reply_text(
            f"✅ Authorized {format_user_mention(target.id, target.first_name, target.username)} (exempt from auto-removal filters).",
            parse_mode=enums.ParseMode.HTML,
        )

    async def unauth_cmd(client: Client, message: Message) -> None:
        if not await ensure_admin_and_bot_perms(
            client, message, delete_after=settings.alert_auto_delete_seconds
        ):
            return
        target = message.reply_to_message.from_user if message.reply_to_message else None
        if target is None:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Reply to a member's message with <code>/unauth</code>.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return
        removed = await db.unauthorize_user(message.chat.id, target.id)
        if removed:
            await message.reply_text(
                f"🗑️ Removed authorization for {format_user_mention(target.id, target.first_name, target.username)}.",
                parse_mode=enums.ParseMode.HTML,
            )
        else:
            await send_temp_message(
                client,
                message.chat.id,
                "ℹ️ That user was not in the authorized list.",
                delete_after=settings.alert_auto_delete_seconds,
            )

    async def inac_cmd(client: Client, message: Message) -> None:
        args = (message.text or "").split()[1:]
        subcommand = "list"
        days_raw = ""

        if len(args) == 1:
            days_raw = args[0]
        elif len(args) == 2 and args[0].lower() in {"warn", "ban"}:
            subcommand = args[0].lower()
            days_raw = args[1]
        else:
            if not await ensure_admin_and_bot_perms(
                client, message, delete_after=settings.alert_auto_delete_seconds
            ):
                return
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Usage:\n"
                "• <code>/inac &lt;days&gt;</code>\n"
                "• <code>/inac warn &lt;days&gt;</code>\n"
                "• <code>/inac ban &lt;days&gt;</code>",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return

        if not await ensure_admin_and_bot_perms(
            client,
            message,
            delete_after=settings.alert_auto_delete_seconds,
            require_restrict=(subcommand == "ban"),
        ):
            return

        if not days_raw.isdigit() or int(days_raw) <= 0:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ <code>&lt;days&gt;</code> must be a positive integer (e.g., <code>/inac 30</code>).",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return

        days = int(days_raw)
        admin_ids = await _get_group_admin_ids(client, message.chat.id)
        inactive_users = await db.get_inactive_users(
            message.chat.id, days=days, exclude_user_ids=admin_ids
        )

        if not inactive_users:
            await message.reply_text(
                f"✅ No tracked non-admin members have been inactive for ≥ <b>{days}</b> days.",
                parse_mode=enums.ParseMode.HTML,
            )
            return

        if subcommand == "list":
            text, markup = _render_inactive_page(inactive_users, days=days, page=0)
            await message.reply_text(
                text,
                parse_mode=enums.ParseMode.HTML,
                reply_markup=markup,
                disable_web_page_preview=True,
            )
            return

        if subcommand == "warn":
            status_msg = await message.reply_text(
                f"📣 Sending inactivity warnings to <b>{len(inactive_users)}</b> members in safe batches...",
                parse_mode=enums.ParseMode.HTML,
            )
            batches = [
                inactive_users[i : i + WARN_BATCH_SIZE]
                for i in range(0, len(inactive_users), WARN_BATCH_SIZE)
            ]
            for idx, batch in enumerate(batches):
                mentions = ", ".join(
                    format_user_mention(u.user_id, u.full_name) for u in batch
                )
                warn_text = (
                    f"⚠️ <b>Inactivity Notice ({days}+ days inactive)</b>\n"
                    f"{mentions}\n\n"
                    "Please participate in the group to stay active!"
                )
                await run_with_floodwait(
                    lambda t=warn_text: client.send_message(
                        chat_id=message.chat.id,
                        text=t,
                        parse_mode=enums.ParseMode.HTML,
                        disable_web_page_preview=True,
                    )
                )
                if idx < len(batches) - 1:
                    await asyncio.sleep(2.5)

            await status_msg.edit_text(
                f"✅ Sent inactivity warnings to <b>{len(inactive_users)}</b> members across <b>{len(batches)}</b> batch(es).",
                parse_mode=enums.ParseMode.HTML,
            )
            return

        if subcommand == "ban":
            assert message.from_user is not None
            caller_id = message.from_user.id
            keyboard = InlineKeyboardMarkup(
                [
                    [
                        InlineKeyboardButton(
                            "✅ Confirm",
                            callback_data=f"inac_ban_ok:{days}:{caller_id}",
                        ),
                        InlineKeyboardButton(
                            "❌ Cancel",
                            callback_data=f"inac_ban_no:{caller_id}",
                        ),
                    ]
                ]
            )
            await message.reply_text(
                f"⚠️ Remove <b>{len(inactive_users)}</b> inactive users (inactive ≥ <b>{days}</b> days)?\n"
                "<i>Members will be kicked and unbanned immediately so they can rejoin via invite link.</i>",
                parse_mode=enums.ParseMode.HTML,
                reply_markup=keyboard,
            )

    async def inac_page_cb(client: Client, query: CallbackQuery) -> None:
        if query.message is None or query.from_user is None or query.data is None:
            return
        chat_id = query.message.chat.id
        if not await is_group_admin(client, chat_id, query.from_user.id):
            await query.answer("⛔ Admin only button.", show_alert=True)
            return

        _, days_str, page_str = query.data.split(":")
        days, page = int(days_str), int(page_str)
        admin_ids = await _get_group_admin_ids(client, chat_id)
        inactive_users = await db.get_inactive_users(
            chat_id, days=days, exclude_user_ids=admin_ids
        )
        text, markup = _render_inactive_page(inactive_users, days=days, page=page)
        await query.answer()
        await query.message.edit_text(
            text,
            parse_mode=enums.ParseMode.HTML,
            reply_markup=markup,
            disable_web_page_preview=True,
        )

    async def inac_ban_cancel_cb(client: Client, query: CallbackQuery) -> None:
        if query.message is None or query.from_user is None or query.data is None:
            return
        chat_id = query.message.chat.id
        if not await is_group_admin(client, chat_id, query.from_user.id):
            await query.answer("⛔ Admin only button.", show_alert=True)
            return
        await query.answer("Cancelled")
        await query.message.edit_text("❌ Inactive member removal cancelled.")

    async def inac_ban_confirm_cb(client: Client, query: CallbackQuery) -> None:
        if query.message is None or query.from_user is None or query.data is None:
            return
        chat_id = query.message.chat.id
        if not await is_group_admin(client, chat_id, query.from_user.id):
            await query.answer("⛔ Admin only button.", show_alert=True)
            return

        _, days_str, _caller_str = query.data.split(":")
        days = int(days_str)
        await query.answer("Removing inactive members...")
        await query.message.edit_text(
            f"⏳ Removing inactive members (≥ <b>{days}</b> days)...",
            parse_mode=enums.ParseMode.HTML,
        )

        admin_ids = await _get_group_admin_ids(client, chat_id)
        inactive_users = await db.get_inactive_users(
            chat_id, days=days, exclude_user_ids=admin_ids
        )

        removed_ids: list[int] = []
        failed_count = 0

        for user in inactive_users:
            try:
                await run_with_floodwait(
                    lambda uid=user.user_id: client.ban_chat_member(chat_id, uid)
                )
                await asyncio.sleep(0.3)
                await run_with_floodwait(
                    lambda uid=user.user_id: client.unban_chat_member(chat_id, uid)
                )
                removed_ids.append(user.user_id)
                await asyncio.sleep(0.5)
            except UserAdminInvalid:
                failed_count += 1
            except FloodWait as exc:
                await asyncio.sleep(float(exc.value) + 1.0)
                failed_count += 1
            except Exception as exc:
                logger.debug("Failed kicking user %s in %s: %s", user.user_id, chat_id, exc)
                failed_count += 1

        await db.remove_user_activity(chat_id, removed_ids)

        await query.message.edit_text(
            f"✅ <b>Inactive Cleanup Complete</b>\n"
            f"• Removed: <b>{len(removed_ids)}</b>\n"
            f"• Skipped / Already Left: <b>{failed_count}</b>",
            parse_mode=enums.ParseMode.HTML,
        )

    app.add_handler(MessageHandler(dupmed_cmd, filters.command("dupmed")), group=0)
    app.add_handler(MessageHandler(duplink_cmd, filters.command("duplink")), group=0)
    app.add_handler(MessageHandler(explink_cmd, filters.command("explink")), group=0)
    app.add_handler(MessageHandler(alldup_cmd, filters.command("alldup")), group=0)
    app.add_handler(MessageHandler(auth_cmd, filters.command("auth")), group=0)
    app.add_handler(MessageHandler(unauth_cmd, filters.command("unauth")), group=0)
    app.add_handler(MessageHandler(inac_cmd, filters.command("inac")), group=0)

    app.add_handler(CallbackQueryHandler(inac_page_cb, filters.regex(r"^inac_page:")), group=0)
    app.add_handler(
        CallbackQueryHandler(inac_ban_cancel_cb, filters.regex(r"^inac_ban_no:")), group=0
    )
    app.add_handler(
        CallbackQueryHandler(inac_ban_confirm_cb, filters.regex(r"^inac_ban_ok:")), group=0
    )