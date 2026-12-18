from __future__ import annotations

import logging
import re
import time
from typing import Any

import aiohttp
from bs4 import BeautifulSoup
from hydrogram import Client, enums
from hydrogram.errors import (
    ChannelInvalid,
    ChannelPrivate,
    FloodWait,
    InviteHashEmpty,
    InviteHashExpired,
    InviteHashInvalid,
    PeerIdInvalid,
    UsernameInvalid,
    UsernameNotOccupied,
)
from hydrogram.raw import functions, types as raw_types

from config import Settings
from database.db import Database
from utils.url_utils import TelegramLinkTarget

logger = logging.getLogger(__name__)

_MEMBER_COUNT_RE = re.compile(r"([\d\s,]+)\s+(members|subscribers)", re.IGNORECASE)
_GENERIC_TG_TITLES = {
    "telegram",
    "telegram messenger",
    "telegram: join group chat",
    "join group chat on telegram",
    "telegram: add folder",
    "add folder on telegram",
    "add folder",
    "telegram: chat folder",
}
_FOLDER_EXPIRED_PHRASES = (
    "has expired",
    "invite link is invalid",
    "link is invalid",
    "folder is invalid",
    "no longer valid",
    "was revoked",
    "has been revoked",
    "doesn't exist",
    "does not exist",
    "not found",
    "sorry, this link",
    "sorry, this folder",
)


class TelegramLinkChecker:
    """Hybrid Telegram link inspector using t.me web preview + optional MTProto fallback."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        session: aiohttp.ClientSession,
        user_client: Client | None = None,
    ) -> None:
        self._settings = settings
        self._db = db
        self._session = session
        self._user_client = user_client

    async def inspect(
        self, target: TelegramLinkTarget, bypass_cache: bool = False
    ) -> dict[str, Any]:
        cache_key = f"tg_v3:{target.kind}:{target.identifier}"
        if not bypass_cache:
            cached = await self._db.get_cached_url_result(cache_key)
            if cached is not None:
                cached_copy = dict(cached)
                cached_copy["input_url"] = target.raw
                cached_copy["cached"] = True
                return cached_copy

        started = time.perf_counter()
        result: dict[str, Any]

        if target.kind == "private_post":
            result = await self._inspect_private_post(target)
        elif target.kind == "private_invite":
            result = await self._inspect_private_invite(target)
        elif target.kind == "folder_invite":
            result = await self._inspect_folder_invite(target)
        elif target.kind == "utility_link":
            result = {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": True,
                "classification": "Telegram Utility Link",
                "final_url": target.preview_url or target.raw,
                "status_code": None,
                "title": target.identifier,
                "member_count": None,
                "approval_required": None,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": None,
            }
        elif target.kind == "public_username":
            result = await self._inspect_public_username(target)
        else:
            result = {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": False,
                "classification": "Unsupported Telegram Link",
                "final_url": target.preview_url or target.raw,
                "status_code": None,
                "title": None,
                "member_count": None,
                "approval_required": None,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": "Unrecognized Telegram link format",
            }

        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
        result["cached"] = False
        await self._db.set_cached_url_result(
            cache_key, result, self._settings.url_cache_ttl_seconds
        )
        return result

    async def _fetch_tme_preview(
        self, preview_url: str, use_og_fallback: bool = False
    ) -> tuple[int | None, str | None, str | None, str | None]:
        """Parse https://t.me/... HTML for title, member/subscriber count, and description."""
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }
        try:
            async with self._session.get(
                preview_url,
                headers=headers,
                allow_redirects=True,
                timeout=aiohttp.ClientTimeout(total=self._settings.request_timeout_seconds),
            ) as resp:
                html_text = await resp.text(errors="replace")
                soup = BeautifulSoup(html_text, "html.parser")
                title_el = soup.select_one(".tgme_page_title span, .tgme_page_title")
                extra_el = soup.select_one(".tgme_page_extra")
                desc_el = soup.select_one(".tgme_page_description")

                title = title_el.get_text(" ", strip=True) if title_el else None
                extra = extra_el.get_text(" ", strip=True) if extra_el else None
                desc = desc_el.get_text(" ", strip=True) if desc_el else None

                if use_og_fallback:
                    if not title:
                        og_title = soup.select_one('meta[property="og:title"]')
                        if og_title and og_title.get("content"):
                            title = str(og_title["content"]).strip()
                    if not desc:
                        og_desc = soup.select_one('meta[property="og:description"]')
                        if og_desc and og_desc.get("content"):
                            desc = str(og_desc["content"]).strip()

                return resp.status, title, extra, desc
        except Exception as exc:
            logger.debug("t.me preview fetch failed for %s: %s", preview_url, exc)
            return None, None, None, None

    @staticmethod
    def _is_generic_placeholder_title(title: str | None) -> bool:
        if not title:
            return True
        norm = " ".join(title.lower().split())
        if norm in _GENERIC_TG_TITLES:
            return True
        if (
            norm.startswith("telegram: contact")
            or norm.startswith("telegram: join")
            or norm.startswith("telegram: add folder")
        ):
            return True
        return False

    @staticmethod
    def _parse_member_count(extra_text: str | None) -> int | None:
        if not extra_text:
            return None
        match = _MEMBER_COUNT_RE.search(extra_text)
        if not match:
            return None
        digits = re.sub(r"[^\d]", "", match.group(1))
        return int(digits) if digits else None

    async def _inspect_folder_invite(self, target: TelegramLinkTarget) -> dict[str, Any]:
        preview_url = target.preview_url or f"https://t.me/addlist/{target.identifier}"

        # Optional MTProto folder check (only if supported by installed library layer)
        if self._user_client is not None:
            chatlists_mod = getattr(functions, "chatlists", None)
            check_cls = getattr(chatlists_mod, "CheckChatlistInvite", None)
            if check_cls is not None:
                try:
                    res = await self._user_client.invoke(check_cls(slug=target.identifier))
                    if type(res).__name__ in {"ChatlistInvite", "ChatlistInviteAlready"}:
                        raw_title = getattr(res, "title", None)
                        folder_title = (
                            getattr(raw_title, "text", None)
                            or (raw_title if isinstance(raw_title, str) else None)
                            or f"Folder {target.identifier}"
                        )
                        return {
                            "input_url": target.raw,
                            "kind": "telegram",
                            "is_valid": True,
                            "classification": "Active Folder Invite (Addlist)",
                            "final_url": preview_url,
                            "status_code": 200,
                            "title": folder_title,
                            "member_count": None,
                            "approval_required": None,
                            "ssl_valid": True,
                            "threat_verdict": "N/A",
                            "error": None,
                        }
                except FloodWait:
                    pass
                except Exception as exc:
                    err_upper = str(exc).upper()
                    if any(
                        code in err_upper
                        for code in (
                            "INVITE_SLUG_EXPIRED",
                            "INVITE_SLUG_INVALID",
                            "INVITE_SLUG_EMPTY",
                            "INVITE_HASH_EXPIRED",
                            "INVITE_HASH_INVALID",
                        )
                    ):
                        return {
                            "input_url": target.raw,
                            "kind": "telegram",
                            "is_valid": False,
                            "classification": "Revoked / Expired Folder Invite",
                            "final_url": preview_url,
                            "status_code": None,
                            "title": None,
                            "member_count": None,
                            "approval_required": None,
                            "ssl_valid": True,
                            "threat_verdict": "N/A",
                            "error": str(exc),
                        }
                    logger.debug("MTProto addlist check fallback for %s: %s", target.identifier, exc)

        # Web preview check: Telegram typically omits member counts on addlist pages,
        # so only mark invalid on explicit expiry/revocation notices or HTTP 404/410.
        status, title, _extra, desc = await self._fetch_tme_preview(
            preview_url, use_og_fallback=True
        )
        if status in {404, 410}:
            return {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": False,
                "classification": "Revoked / Expired Folder Invite",
                "final_url": preview_url,
                "status_code": status,
                "title": None,
                "member_count": None,
                "approval_required": None,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": f"Folder invite returned HTTP {status}",
            }

        combined_lower = f"{title or ''} {desc or ''}".lower()
        if any(phrase in combined_lower for phrase in _FOLDER_EXPIRED_PHRASES):
            return {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": False,
                "classification": "Revoked / Expired Folder Invite",
                "final_url": preview_url,
                "status_code": status,
                "title": None,
                "member_count": None,
                "approval_required": None,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": "Folder invite link is expired, revoked, or invalid",
            }

        has_real_title = not self._is_generic_placeholder_title(title)
        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": True,
            "classification": (
                "Active Folder Invite (Addlist)"
                if has_real_title
                else "Telegram Folder Invite (Addlist)"
            ),
            "final_url": preview_url,
            "status_code": status,
            "title": title if has_real_title else f"Folder {target.identifier}",
            "member_count": None,
            "approval_required": None,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": None,
        }

    async def _inspect_public_username(self, target: TelegramLinkTarget) -> dict[str, Any]:
        preview_url = target.preview_url or f"https://t.me/{target.identifier}"
        status, title, extra, desc = await self._fetch_tme_preview(preview_url)

        desc_lower = (desc or "").lower()
        is_expired_or_missing = any(
            phrase in desc_lower
            for phrase in ("expired", "doesn't exist", "does not exist", "not found")
        )

        if (
            not self._is_generic_placeholder_title(title)
            and extra is not None
            and not is_expired_or_missing
        ):
            members = self._parse_member_count(extra)
            kind_label = "Active Public Channel/Group"
            if extra.startswith("@"):
                kind_label = "Active Public User/Bot"
            elif "subscriber" in extra.lower():
                kind_label = "Active Public Channel"
            elif "member" in extra.lower():
                kind_label = "Active Public Group"

            return {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": True,
                "classification": kind_label,
                "final_url": preview_url,
                "status_code": status,
                "title": title,
                "member_count": members,
                "approval_required": False,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": None,
            }

        if self._user_client is not None:
            return await self._mtproto_resolve_username(target, preview_url, status)

        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": False,
            "classification": "Banned / Unavailable / Unoccupied",
            "final_url": preview_url,
            "status_code": status,
            "title": None,
            "member_count": None,
            "approval_required": None,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": "Username not found, expired, or banned on Telegram",
        }

    async def _mtproto_resolve_username(
        self, target: TelegramLinkTarget, preview_url: str, http_status: int | None
    ) -> dict[str, Any]:
        assert self._user_client is not None
        try:
            chat = await self._user_client.get_chat(target.identifier)
            chat_type = getattr(chat, "type", None)
            if chat_type == enums.ChatType.CHANNEL:
                label = "Active Public Channel"
            elif chat_type in {enums.ChatType.SUPERGROUP, enums.ChatType.GROUP}:
                label = "Active Public Group"
            elif chat_type == enums.ChatType.BOT:
                label = "Active Telegram Bot"
            else:
                label = "Active Telegram User"

            title = getattr(chat, "title", None) or " ".join(
                filter(None, [getattr(chat, "first_name", None), getattr(chat, "last_name", None)])
            )
            return {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": True,
                "classification": label,
                "final_url": preview_url,
                "status_code": http_status,
                "title": title or target.identifier,
                "member_count": getattr(chat, "members_count", None),
                "approval_required": False,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": None,
            }
        except (UsernameNotOccupied, UsernameInvalid, PeerIdInvalid):
            classification = "Unoccupied / Invalid Username"
            err = "Username does not exist"
        except (ChannelPrivate, ChannelInvalid):
            classification = "Banned / Private / Unavailable"
            err = "Channel is banned or inaccessible"
        except FloodWait as exc:
            classification = "Rate Limited (FloodWait)"
            err = f"MTProto FloodWait ({exc.value}s)"
        except Exception as exc:
            classification = "Unavailable"
            err = str(exc)

        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": False,
            "classification": classification,
            "final_url": preview_url,
            "status_code": http_status,
            "title": None,
            "member_count": None,
            "approval_required": None,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": err,
        }

    async def _inspect_private_invite(self, target: TelegramLinkTarget) -> dict[str, Any]:
        preview_url = target.preview_url or f"https://t.me/+{target.identifier}"
        status, title, extra, desc = await self._fetch_tme_preview(preview_url)

        if self._user_client is not None:
            return await self._mtproto_check_invite(target, preview_url, status)

        desc_lower = (desc or "").lower()
        is_expired = any(
            phrase in desc_lower
            for phrase in ("expired", "revoked", "invalid", "doesn't exist", "does not exist")
        )

        # Valid t.me/+hash preview typically has a real chat title and member/subscriber counter
        if (
            not self._is_generic_placeholder_title(title)
            and extra is not None
            and not is_expired
        ):
            members = self._parse_member_count(extra)
            return {
                "input_url": target.raw,
                "kind": "telegram",
                "is_valid": True,
                "classification": "Active Private Invite",
                "final_url": preview_url,
                "status_code": status,
                "title": title,
                "member_count": members,
                "approval_required": None,
                "ssl_valid": True,
                "threat_verdict": "N/A",
                "error": None,
            }

        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": False,
            "classification": "Revoked / Expired Invite",
            "final_url": preview_url,
            "status_code": status,
            "title": None,
            "member_count": None,
            "approval_required": None,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": "Invite link is expired, revoked, or invalid",
        }

    async def _mtproto_check_invite(
        self, target: TelegramLinkTarget, preview_url: str, http_status: int | None
    ) -> dict[str, Any]:
        assert self._user_client is not None
        try:
            res = await self._user_client.invoke(
                functions.messages.CheckChatInvite(hash=target.identifier)
            )
            if isinstance(res, raw_types.ChatInviteAlready):
                chat = res.chat
                return {
                    "input_url": target.raw,
                    "kind": "telegram",
                    "is_valid": True,
                    "classification": "Active Private Invite (Joined)",
                    "final_url": preview_url,
                    "status_code": http_status,
                    "title": getattr(chat, "title", "Private Chat"),
                    "member_count": getattr(chat, "participants_count", None),
                    "approval_required": False,
                    "ssl_valid": True,
                    "threat_verdict": "N/A",
                    "error": None,
                }
            if isinstance(res, raw_types.ChatInvite):
                approval = bool(getattr(res, "request_needed", False))
                label = (
                    "Active Private Invite (Approval Required)"
                    if approval
                    else "Active Private Invite"
                )
                return {
                    "input_url": target.raw,
                    "kind": "telegram",
                    "is_valid": True,
                    "classification": label,
                    "final_url": preview_url,
                    "status_code": http_status,
                    "title": getattr(res, "title", "Private Chat"),
                    "member_count": getattr(res, "participants_count", None),
                    "approval_required": approval,
                    "ssl_valid": True,
                    "threat_verdict": "N/A",
                    "error": None,
                }
            if isinstance(res, raw_types.ChatInvitePeek):
                chat = res.chat
                return {
                    "input_url": target.raw,
                    "kind": "telegram",
                    "is_valid": True,
                    "classification": "Active Private Invite (Temporary Peek)",
                    "final_url": preview_url,
                    "status_code": http_status,
                    "title": getattr(chat, "title", "Private Chat"),
                    "member_count": getattr(chat, "participants_count", None),
                    "approval_required": False,
                    "ssl_valid": True,
                    "threat_verdict": "N/A",
                    "error": None,
                }
        except (InviteHashExpired, InviteHashInvalid, InviteHashEmpty):
            classification = "Revoked / Expired Invite"
            err = "Invite hash expired or revoked"
        except ChannelPrivate:
            classification = "Banned / Restricted Chat"
            err = "Target chat is banned or inaccessible"
        except FloodWait as exc:
            classification = "Rate Limited (FloodWait)"
            err = f"MTProto FloodWait ({exc.value}s)"
        except Exception as exc:
            classification = "Unavailable"
            err = str(exc)

        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": False,
            "classification": classification,
            "final_url": preview_url,
            "status_code": http_status,
            "title": None,
            "member_count": None,
            "approval_required": None,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": err,
        }

    async def _inspect_private_post(self, target: TelegramLinkTarget) -> dict[str, Any]:
        preview_url = target.preview_url or target.raw
        chan_part = target.identifier.split("/")[0]
        if self._user_client is not None and chan_part.lstrip("-").isdigit():
            try:
                chat = await self._user_client.get_chat(int(chan_part))
                return {
                    "input_url": target.raw,
                    "kind": "telegram",
                    "is_valid": True,
                    "classification": "Private Channel/Group Post (Accessible)",
                    "final_url": preview_url,
                    "status_code": 200,
                    "title": getattr(chat, "title", chan_part),
                    "member_count": getattr(chat, "members_count", None),
                    "approval_required": None,
                    "ssl_valid": True,
                    "threat_verdict": "N/A",
                    "error": None,
                }
            except Exception:
                pass

        return {
            "input_url": target.raw,
            "kind": "telegram",
            "is_valid": True,
            "classification": "Private Channel/Group Post (Members Only)",
            "final_url": preview_url,
            "status_code": None,
            "title": f"Internal Chat {chan_part}",
            "member_count": None,
            "approval_required": True,
            "ssl_valid": True,
            "threat_verdict": "N/A",
            "error": None,
        }