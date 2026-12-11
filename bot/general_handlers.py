from __future__ import annotations

import html
import time

from hydrogram import Client, enums, filters
from hydrogram.handlers import CallbackQueryHandler, MessageHandler
from hydrogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from config import Settings
from database.db import Database
from utils.tg_helpers import send_temp_message

HELP_TEXT = (
    "📖 <b>All-in-One URL, Media Checker &amp; Group Guard</b>\n\n"
    "📊 <b>General &amp; Group Statistics</b>\n"
    "• <code>/start</code> — Check bot readiness\n"
    "• <code>/help</code> — Show this command directory\n"
    "• <code>/stats</code> — All-time group media, link &amp; blocked stats\n"
    "• <code>/weekstats</code> — Last 7 days stats, daily average &amp; top members\n"
    "• <code>/monthstats</code> — Last 30 days stats with category shares\n\n"
    "🛡️ <b>Admin Group Moderation</b>\n"
    "• <code>/dupmed</code> — Toggle auto-removal of duplicate media (ON/OFF)\n"
    "• <code>/duplink</code> — Toggle auto-removal of duplicate links (ON/OFF)\n"
    "• <code>/explink</code> — Toggle auto-removal of expired/invalid links (ON/OFF)\n"
    "• <code>/alldup</code> — Master toggle for all media &amp; link filters\n"
    "• <code>/inac &lt;days&gt;</code> — List members inactive for ≥ N days\n"
    "• <code>/inac warn &lt;days&gt;</code> — Mention inactive members in safe batches\n"
    "• <code>/inac ban &lt;days&gt;</code> — Kick inactive members (with confirmation)\n"
    "• <code>/auth</code> / <code>/unauth</code> — Reply to exempt/unexempt a member from auto-filters\n\n"
    "🔍 <b>Telegram &amp; Web URL Inspector</b>\n"
    "• <code>/check &lt;links&gt;</code> — Inspect <code>t.me</code>, <code>@username</code>, or web URLs\n"
    "• <code>/bulk</code> — Reply to or upload a <code>.txt</code>/<code>.csv</code> file to batch-check links"
)


def _format_stats_report(
    title: str,
    stats: dict,
    days_window: int | None = None,
    include_percentages: bool = False,
) -> str:
    counts = stats["counts"]
    top = stats["top_contributors"]

    total_items = (
        counts["photo"]
        + counts["video"]
        + counts["document"]
        + counts["audio"]
        + counts["sticker_gif"]
        + counts["link"]
    )

    def _pct(val: int) -> str:
        if not include_percentages or total_items == 0:
            return ""
        return f" ({(val / total_items) * 100:.1f}%)"

    lines = [
        f"📊 <b>{html.escape(title)}</b>",
        "",
        f"🖼️ <b>Photos:</b> {counts['photo']}{_pct(counts['photo'])}",
        f"🎬 <b>Videos:</b> {counts['video']}{_pct(counts['video'])}",
        f"📁 <b>Documents/Files:</b> {counts['document']}{_pct(counts['document'])}",
        f"🎵 <b>Audio/Voice:</b> {counts['audio']}{_pct(counts['audio'])}",
        f"🎭 <b>Stickers/GIFs:</b> {counts['sticker_gif']}{_pct(counts['sticker_gif'])}",
        f"🔗 <b>Links Shared:</b> {counts['link']}{_pct(counts['link'])}",
        f"🚫 <b>Duplicates Blocked:</b> {counts['dup_blocked']}",
        f"⏳ <b>Expired/Invalid Links Blocked:</b> {counts.get('exp_blocked', 0)}",
        f"📦 <b>Total Tracked Items:</b> {total_items}",
    ]

    if days_window is not None:
        daily_avg = total_items / max(1, days_window)
        lines.append(f"📈 <b>Daily Average:</b> {daily_avg:.1f} items/day")

    if top:
        lines.extend(["", "🏆 <b>Top Contributors:</b>"])
        for idx, member in enumerate(top, start=1):
            name = html.escape(member["full_name"])
            uname = f" (@{html.escape(member['username'])})" if member.get("username") else ""
            lines.append(f"{idx}. {name}{uname} — <b>{member['total']}</b>")

    return "\n".join(lines)


def register_general_handlers(app: Client, db: Database, settings: Settings) -> None:
    async def start_cmd(client: Client, message: Message) -> None:
        me = await client.get_me()
        add_url = f"https://t.me/{me.username}?startgroup=true" if me.username else "https://t.me"
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("📖 Help & Commands", callback_data="help_menu"),
                    InlineKeyboardButton("➕ Add to Group", url=add_url),
                ]
            ]
        )
        await message.reply_text(
            "👋 Bot is ready!",
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )

    async def help_cmd(_client: Client, message: Message) -> None:
        await message.reply_text(
            HELP_TEXT,
            parse_mode=enums.ParseMode.HTML,
            disable_web_page_preview=True,
        )

    async def help_callback(_client: Client, query: CallbackQuery) -> None:
        await query.answer()
        if query.message:
            await query.message.edit_text(
                HELP_TEXT,
                parse_mode=enums.ParseMode.HTML,
                disable_web_page_preview=True,
            )

    async def stats_cmd(client: Client, message: Message) -> None:
        if message.chat.type not in {enums.ChatType.GROUP, enums.ChatType.SUPERGROUP}:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Run /stats inside a group chat.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return
        stats = await db.get_group_stats(message.chat.id)
        report = _format_stats_report("All-Time Group Media & Link Stats", stats)
        await message.reply_text(report, parse_mode=enums.ParseMode.HTML)

    async def weekstats_cmd(client: Client, message: Message) -> None:
        if message.chat.type not in {enums.ChatType.GROUP, enums.ChatType.SUPERGROUP}:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Run /weekstats inside a group chat.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return
        since = int(time.time()) - (7 * 86400)
        stats = await db.get_group_stats(message.chat.id, since_ts=since)
        report = _format_stats_report(
            "Last 7 Days Group Stats", stats, days_window=7, include_percentages=False
        )
        await message.reply_text(report, parse_mode=enums.ParseMode.HTML)

    async def monthstats_cmd(client: Client, message: Message) -> None:
        if message.chat.type not in {enums.ChatType.GROUP, enums.ChatType.SUPERGROUP}:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Run /monthstats inside a group chat.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return
        since = int(time.time()) - (30 * 86400)
        stats = await db.get_group_stats(message.chat.id, since_ts=since)
        report = _format_stats_report(
            "Last 30 Days Group Stats", stats, days_window=30, include_percentages=True
        )
        await message.reply_text(report, parse_mode=enums.ParseMode.HTML)

    app.add_handler(MessageHandler(start_cmd, filters.command("start")), group=0)
    app.add_handler(MessageHandler(help_cmd, filters.command("help")), group=0)
    app.add_handler(MessageHandler(stats_cmd, filters.command("stats")), group=0)
    app.add_handler(MessageHandler(weekstats_cmd, filters.command("weekstats")), group=0)
    app.add_handler(MessageHandler(monthstats_cmd, filters.command("monthstats")), group=0)
    app.add_handler(CallbackQueryHandler(help_callback, filters.regex(r"^help_menu$")), group=0)