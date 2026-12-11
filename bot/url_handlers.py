from __future__ import annotations

import asyncio
import html
import logging
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from hydrogram import Client, enums, filters
from hydrogram.errors import FloodWait, MessageNotModified
from hydrogram.handlers import CallbackQueryHandler, MessageHandler
from hydrogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from checkers.tg_checker import TelegramLinkChecker
from checkers.web_checker import WebURLChecker
from config import Settings
from utils.exporter import export_json, export_report_csv, export_url_list
from utils.tg_helpers import send_temp_message
from utils.url_utils import (
    classify_telegram_link,
    extract_links_from_csv_bytes,
    extract_links_from_message,
    extract_links_from_text,
)

logger = logging.getLogger(__name__)


class BulkSessionStore:
    """In-memory bounded store for bulk inspection results with 30-minute TTL."""

    def __init__(self, ttl_seconds: int = 1800, max_sessions: int = 200) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._store: dict[str, tuple[float, int, list[dict[str, Any]]]] = {}

    def put(self, owner_id: int, results: list[dict[str, Any]]) -> str:
        self._purge()
        if len(self._store) >= self._max_sessions:
            oldest_key = min(self._store, key=lambda k: self._store[k][0])
            self._store.pop(oldest_key, None)
        sid = uuid.uuid4().hex[:10]
        self._store[sid] = (time.time() + self._ttl, owner_id, results)
        return sid

    def get(self, sid: str) -> tuple[int, list[dict[str, Any]]] | None:
        self._purge()
        item = self._store.get(sid)
        if item is None:
            return None
        return item[1], item[2]

    def _purge(self) -> None:
        now = time.time()
        expired = [k for k, (exp, _, _) in self._store.items() if exp <= now]
        for k in expired:
            self._store.pop(k, None)


def _progress_bar(done: int, total: int, width: int = 12) -> str:
    if total <= 0:
        return "[" + "░" * width + "] 0%"
    ratio = min(1.0, done / total)
    filled = int(round(ratio * width))
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {int(ratio * 100)}% ({done}/{total})"


def _format_single_result_line(idx: int, res: dict[str, Any]) -> str:
    icon = "✅" if res["is_valid"] else "❌"
    input_disp = html.escape(res["input_url"])
    classification = html.escape(str(res["classification"]))
    latency = res.get("latency_ms", 0)
    cached_tag = " ⚡" if res.get("cached") else ""

    details: list[str] = [f"{classification} • {latency}ms{cached_tag}"]
    if res.get("title"):
        details.append(f"Title: <i>{html.escape(str(res['title'])[:70])}</i>")
    if res.get("member_count") is not None:
        details.append(f"Members: <b>{res['member_count']:,}</b>")
    if res["kind"] == "web":
        ssl_val = res.get("ssl_valid")
        if ssl_val is True:
            details.append("SSL: 🔒 Valid")
        elif ssl_val is False:
            details.append("SSL: ⚠️ Invalid")
        threat = res.get("threat_verdict")
        if threat and threat != "Not Configured":
            details.append(f"Threat: {html.escape(str(threat))}")
    if res.get("error"):
        details.append(f"Note: <code>{html.escape(str(res['error'])[:80])}</code>")

    return f"{idx}. {icon} <code>{input_disp}</code>\n    └ {' | '.join(details)}"


def _build_bulk_view(
    sid: str, results: list[dict[str, Any]], filter_mode: str = "all"
) -> tuple[str, InlineKeyboardMarkup]:
    total = len(results)
    valid_items = [r for r in results if r["is_valid"]]
    invalid_items = [r for r in results if not r["is_valid"]]
    tg_items = [r for r in results if r["kind"] == "telegram"]
    web_items = [r for r in results if r["kind"] == "web"]

    if filter_mode == "valid":
        shown = valid_items
        label = "✅ Valid Only"
    elif filter_mode == "invalid":
        shown = invalid_items
        label = "❌ Invalid / Revoked"
    elif filter_mode == "tg":
        shown = tg_items
        label = "📱 Telegram Links"
    elif filter_mode == "web":
        shown = web_items
        label = "🌐 Web URLs"
    else:
        shown = results
        label = "📋 All Links"

    header = [
        f"🔍 <b>URL Inspection Report — {label}</b>",
        f"Total: <b>{total}</b> | ✅ Valid: <b>{len(valid_items)}</b> | ❌ Invalid: <b>{len(invalid_items)}</b> | 📱 TG: <b>{len(tg_items)}</b> | 🌐 Web: <b>{len(web_items)}</b>",
        "",
    ]

    preview_limit = 15
    body_lines = [
        _format_single_result_line(i, item)
        for i, item in enumerate(shown[:preview_limit], start=1)
    ]
    if not body_lines:
        body_lines.append("<i>No links match this filter.</i>")
    elif len(shown) > preview_limit:
        body_lines.append(
            f"\n<i>…and {len(shown) - preview_limit} more items. Download full reports below.</i>"
        )

    keyboard = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(f"All ({total})", callback_data=f"blk_flt:{sid}:all"),
                InlineKeyboardButton(f"✅ ({len(valid_items)})", callback_data=f"blk_flt:{sid}:valid"),
                InlineKeyboardButton(f"❌ ({len(invalid_items)})", callback_data=f"blk_flt:{sid}:invalid"),
                InlineKeyboardButton(f"📱 ({len(tg_items)})", callback_data=f"blk_flt:{sid}:tg"),
                InlineKeyboardButton(f"🌐 ({len(web_items)})", callback_data=f"blk_flt:{sid}:web"),
            ],
            [
                InlineKeyboardButton("📄 valid_links.txt", callback_data=f"blk_exp:{sid}:valid"),
                InlineKeyboardButton("🚫 invalid_or_revoked.txt", callback_data=f"blk_exp:{sid}:invalid"),
            ],
            [
                InlineKeyboardButton("📊 full_report.csv", callback_data=f"blk_exp:{sid}:csv"),
                InlineKeyboardButton("🧾 report.json", callback_data=f"blk_exp:{sid}:json"),
            ],
        ]
    )
    return "\n".join(header + body_lines), keyboard


def register_url_handlers(
    app: Client,
    settings: Settings,
    tg_checker: TelegramLinkChecker,
    web_checker: WebURLChecker,
) -> None:
    store = BulkSessionStore()

    async def inspect_many(
        targets: list[str],
        progress_msg: Message | None = None,
    ) -> list[dict[str, Any]]:
        sem = asyncio.Semaphore(settings.max_concurrent_checks)
        total = len(targets)
        completed = 0
        last_edit = time.monotonic()
        lock = asyncio.Lock()

        async def _worker(index: int, raw: str) -> tuple[int, dict[str, Any]]:
            nonlocal completed, last_edit
            async with sem:
                tg_target = classify_telegram_link(raw)
                if tg_target is not None:
                    res = await tg_checker.inspect(tg_target)
                else:
                    res = await web_checker.inspect(raw)

            async with lock:
                completed += 1
                now = time.monotonic()
                if progress_msg is not None and (completed == total or now - last_edit >= 1.5):
                    last_edit = now
                    try:
                        await progress_msg.edit_text(
                            f"⏳ <b>Inspecting {total} link(s)...</b>\n<code>{_progress_bar(completed, total)}</code>",
                            parse_mode=enums.ParseMode.HTML,
                        )
                    except (MessageNotModified, FloodWait):
                        pass
            return index, res

        pairs = await asyncio.gather(*(_worker(i, u) for i, u in enumerate(targets)))
        pairs.sort(key=lambda pair: pair[0])
        return [res for _, res in pairs]

    async def check_cmd(client: Client, message: Message) -> None:
        raw_arg = " ".join((message.text or "").split()[1:])
        links = extract_links_from_text(raw_arg, include_mentions=True)
        if not links and message.reply_to_message is not None:
            links = extract_links_from_message(message.reply_to_message, include_mentions=True)

        if not links:
            await send_temp_message(
                client,
                message.chat.id,
                "⚠️ Provide URLs or @usernames to inspect.\nExample: <code>/check https://example.com t.me/telegram</code>",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return

        links = links[:50]
        status_msg = await message.reply_text(
            f"⏳ <b>Inspecting {len(links)} link(s)...</b>\n<code>{_progress_bar(0, len(links))}</code>",
            parse_mode=enums.ParseMode.HTML,
        )
        results = await inspect_many(links, progress_msg=status_msg)

        if len(results) <= 10:
            lines = ["🔍 <b>URL &amp; Telegram Link Inspection</b>", ""]
            for idx, r in enumerate(results, start=1):
                lines.append(_format_single_result_line(idx, r))
            await status_msg.edit_text(
                "\n".join(lines),
                parse_mode=enums.ParseMode.HTML,
                disable_web_page_preview=True,
            )
        else:
            owner_id = message.from_user.id if message.from_user else 0
            sid = store.put(owner_id, results)
            text, markup = _build_bulk_view(sid, results, filter_mode="all")
            await status_msg.edit_text(
                text,
                parse_mode=enums.ParseMode.HTML,
                reply_markup=markup,
                disable_web_page_preview=True,
            )

    async def process_bulk_document(client: Client, trigger_msg: Message, doc_msg: Message) -> None:
        doc = doc_msg.document
        if doc is None:
            return
        filename = (doc.file_name or "").lower()
        if not (filename.endswith(".txt") or filename.endswith(".csv")):
            await send_temp_message(
                client,
                trigger_msg.chat.id,
                "⚠️ Only <code>.txt</code> and <code>.csv</code> files are supported for bulk link checking.",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return

        if doc.file_size and doc.file_size > settings.max_bulk_file_bytes:
            max_mb = settings.max_bulk_file_bytes / (1024 * 1024)
            await send_temp_message(
                client,
                trigger_msg.chat.id,
                f"⚠️ File exceeds maximum size limit ({max_mb:.1f} MB).",
                delete_after=settings.alert_auto_delete_seconds,
            )
            return

        status_msg = await trigger_msg.reply_text("📥 Downloading and parsing link file...")
        links: list[str] = []

        with tempfile.TemporaryDirectory(prefix="tg_bulk_in_") as tmp_dir:
            dest_path = Path(tmp_dir) / Path(doc.file_name or "links.txt").name
            try:
                downloaded = await doc_msg.download(file_name=str(dest_path))
                if not downloaded:
                    await status_msg.edit_text("❌ Failed to download the uploaded file.")
                    return
                raw_bytes = Path(downloaded).read_bytes()
                if filename.endswith(".csv"):
                    links = extract_links_from_csv_bytes(raw_bytes)
                else:
                    links = extract_links_from_text(
                        raw_bytes.decode("utf-8", errors="replace"),
                        include_mentions=True,
                    )
            finally:
                if dest_path.exists():
                    dest_path.unlink(missing_ok=True)

        if not links:
            await status_msg.edit_text("⚠️ No valid HTTP(S), t.me, or @username links found in the file.")
            return

        truncated_note = ""
        if len(links) > settings.max_bulk_urls:
            links = links[: settings.max_bulk_urls]
            truncated_note = f"\n<i>(Capped at first {settings.max_bulk_urls} unique links)</i>"

        await status_msg.edit_text(
            f"⏳ <b>Inspecting {len(links)} link(s)...</b>{truncated_note}\n<code>{_progress_bar(0, len(links))}</code>",
            parse_mode=enums.ParseMode.HTML,
        )
        results = await inspect_many(links, progress_msg=status_msg)
        owner_id = trigger_msg.from_user.id if trigger_msg.from_user else 0
        sid = store.put(owner_id, results)
        text, markup = _build_bulk_view(sid, results, filter_mode="all")
        await status_msg.edit_text(
            text,
            parse_mode=enums.ParseMode.HTML,
            reply_markup=markup,
            disable_web_page_preview=True,
        )

    async def bulk_cmd(client: Client, message: Message) -> None:
        if message.document is not None:
            await process_bulk_document(client, message, message)
            return
        if message.reply_to_message is not None and message.reply_to_message.document is not None:
            await process_bulk_document(client, message, message.reply_to_message)
            return

        await send_temp_message(
            client,
            message.chat.id,
            "⚠️ Upload a <code>.txt</code> or <code>.csv</code> file with caption <code>/bulk</code>, or reply <code>/bulk</code> to an uploaded file.",
            delete_after=settings.alert_auto_delete_seconds,
        )

    async def private_doc_handler(client: Client, message: Message) -> None:
        if message.document is None:
            return
        fname = (message.document.file_name or "").lower()
        if fname.endswith(".txt") or fname.endswith(".csv"):
            await process_bulk_document(client, message, message)

    async def bulk_filter_cb(_client: Client, query: CallbackQuery) -> None:
        if query.data is None or query.message is None:
            return
        _, sid, mode = query.data.split(":")
        entry = store.get(sid)
        if entry is None:
            await query.answer("⏳ Report session expired. Re-run /bulk or /check.", show_alert=True)
            return
        _owner_id, results = entry
        text, markup = _build_bulk_view(sid, results, filter_mode=mode)
        await query.answer()
        try:
            await query.message.edit_text(
                text,
                parse_mode=enums.ParseMode.HTML,
                reply_markup=markup,
                disable_web_page_preview=True,
            )
        except MessageNotModified:
            pass

    async def bulk_export_cb(_client: Client, query: CallbackQuery) -> None:
        if query.data is None or query.message is None:
            return
        _, sid, fmt = query.data.split(":")
        entry = store.get(sid)
        if entry is None:
            await query.answer("⏳ Report session expired. Re-run /bulk or /check.", show_alert=True)
            return
        _owner_id, results = entry
        await query.answer("Generating report...")

        with tempfile.TemporaryDirectory(prefix="tg_bulk_out_") as tmp_dir:
            out_dir = Path(tmp_dir)
            out_path: Path | None = None
            caption = ""
            try:
                if fmt == "valid":
                    urls = [r["input_url"] for r in results if r["is_valid"]]
                    out_path = export_url_list(out_dir / "valid_links.txt", urls)
                    caption = f"✅ Valid Links ({len(urls)})"
                elif fmt == "invalid":
                    urls = [r["input_url"] for r in results if not r["is_valid"]]
                    out_path = export_url_list(out_dir / "invalid_or_revoked.txt", urls)
                    caption = f"❌ Invalid / Revoked Links ({len(urls)})"
                elif fmt == "csv":
                    out_path = export_report_csv(out_dir / "full_report.csv", results)
                    caption = f"📊 Full Inspection Report ({len(results)} rows)"
                elif fmt == "json":
                    out_path = export_json(out_dir / "report.json", results)
                    caption = f"🧾 JSON Report ({len(results)} records)"

                if out_path is not None and out_path.exists():
                    await query.message.reply_document(
                        document=str(out_path),
                        caption=caption,
                    )
            finally:
                if out_path is not None and out_path.exists():
                    out_path.unlink(missing_ok=True)

    app.add_handler(MessageHandler(check_cmd, filters.command("check")), group=0)
    app.add_handler(MessageHandler(bulk_cmd, filters.command("bulk")), group=0)
    app.add_handler(
        MessageHandler(private_doc_handler, filters.private & filters.document & ~filters.command(["bulk"])),
        group=0,
    )
    app.add_handler(CallbackQueryHandler(bulk_filter_cb, filters.regex(r"^blk_flt:")), group=0)
    app.add_handler(CallbackQueryHandler(bulk_export_cb, filters.regex(r"^blk_exp:")), group=0)
