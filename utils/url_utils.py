from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

if TYPE_CHECKING:
    from hydrogram.types import Message

from hydrogram.enums import MessageEntityType

TRACKING_PARAM_PREFIXES = ("utm_",)
TRACKING_PARAM_EXACT = {
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "ref",
    "ref_src",
    "ref_url",
    "igshid",
    "si",
    "feature",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "yclid",
}

_RAW_URL_REGEX = re.compile(
    r"(?:(?:https?://|tg://)[^\s<>\"'\]\)]+|(?<![@\w.-])(?:t\.me|telegram\.me|telegram\.dog)/[^\s<>\"'\]\)]+)",
    re.IGNORECASE,
)
_TG_USERNAME_REGEX = re.compile(r"(?<![\w.])@([a-zA-Z][a-zA-Z0-9_]{3,31})\b")
_TRAILING_PUNCT = ".,;:!?)]}'\""


@dataclass(frozen=True, slots=True)
class TelegramLinkTarget:
    raw: str
    kind: str  # public_username | private_invite | private_post | unknown
    identifier: str
    preview_url: str | None


def normalize_url(raw_url: str) -> str:
    """Canonicalize URLs so disguised duplicates (www., tracking params, casing, trailing /) match."""
    cleaned = raw_url.strip().rstrip(_TRAILING_PUNCT)
    if cleaned.startswith("@") and len(cleaned) > 1:
        return f"https://t.me/{cleaned[1:].lower()}"

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "https").lower()
    if scheme in {"telegram.me", "telegram.dog"}:
        scheme = "https"

    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host in {"telegram.me", "telegram.dog"}:
        host = "t.me"

    port = parsed.port
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if (port is None or default_port) else f"{host}:{port}"

    path = re.sub(r"/{2,}", "/", parsed.path or "")
    if path != "/":
        path = path.rstrip("/")
    else:
        path = ""

    if host != "t.me":
        path = path.lower()

    filtered_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith(TRACKING_PARAM_PREFIXES)
        and k.lower() not in TRACKING_PARAM_EXACT
    ]
    filtered_query.sort(key=lambda pair: (pair[0].lower(), pair[1]))
    query_str = urlencode(filtered_query, doseq=True)

    return urlunparse((scheme, netloc, path, "", query_str, ""))


def classify_telegram_link(raw_target: str) -> TelegramLinkTarget | None:
    """Parse t.me/*, telegram.me/*, tg://resolve?..., and @username into structured targets."""
    token = raw_target.strip().rstrip(_TRAILING_PUNCT)
    if not token:
        return None

    if token.startswith("@"):
        uname = token[1:].strip()
        if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{3,31}", uname):
            return TelegramLinkTarget(
                raw=token,
                kind="public_username",
                identifier=uname,
                preview_url=f"https://t.me/{uname}",
            )
        return None

    if token.lower().startswith("tg://"):
        parsed_tg = urlparse(token)
        action = (parsed_tg.hostname or "").lower()
        qs = dict(parse_qsl(parsed_tg.query))
        if action == "resolve" and "domain" in qs:
            domain = qs["domain"].lstrip("@")
            return TelegramLinkTarget(
                raw=token,
                kind="public_username",
                identifier=domain,
                preview_url=f"https://t.me/{domain}",
            )
        if action == "join" and "invite" in qs:
            inv = qs["invite"]
            return TelegramLinkTarget(
                raw=token,
                kind="private_invite",
                identifier=inv,
                preview_url=f"https://t.me/+{inv}",
            )
        return TelegramLinkTarget(raw=token, kind="unknown", identifier=token, preview_url=None)

    candidate = token if "://" in token else f"https://{token}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]

    if host not in {"t.me", "telegram.me", "telegram.dog"}:
        return None

    parts = [p for p in parsed.path.split("/") if p]
    if not parts:
        return TelegramLinkTarget(raw=token, kind="unknown", identifier="", preview_url="https://t.me")

    first = parts[0]
    if first.startswith("+") and len(first) > 1:
        invite_hash = first[1:]
        return TelegramLinkTarget(
            raw=token,
            kind="private_invite",
            identifier=invite_hash,
            preview_url=f"https://t.me/+{invite_hash}",
        )

    if first.lower() == "joinchat" and len(parts) >= 2:
        invite_hash = parts[1]
        return TelegramLinkTarget(
            raw=token,
            kind="private_invite",
            identifier=invite_hash,
            preview_url=f"https://t.me/joinchat/{invite_hash}",
        )

    if first.lower() == "c" and len(parts) >= 2 and parts[1].isdigit():
        chan_id = parts[1]
        msg_id = parts[2] if len(parts) >= 3 else ""
        ident = f"-100{chan_id}/{msg_id}" if msg_id else f"-100{chan_id}"
        preview = f"https://t.me/c/{chan_id}/{msg_id}" if msg_id else f"https://t.me/c/{chan_id}"
        return TelegramLinkTarget(
            raw=token,
            kind="private_post",
            identifier=ident,
            preview_url=preview,
        )

    if first.lower() == "s" and len(parts) >= 2:
        uname = parts[1].lstrip("@")
        return TelegramLinkTarget(
            raw=token,
            kind="public_username",
            identifier=uname,
            preview_url=f"https://t.me/{uname}",
        )

    uname = first.lstrip("@")
    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{3,31}", uname):
        return TelegramLinkTarget(
            raw=token,
            kind="public_username",
            identifier=uname,
            preview_url=f"https://t.me/{uname}",
        )

    return TelegramLinkTarget(raw=token, kind="unknown", identifier=first, preview_url=f"https://t.me/{first}")


def extract_links_from_text(text: str, include_mentions: bool = True) -> list[str]:
    """Extract unique HTTP(S), tg://, t.me/* links, and optional @usernames preserving order."""
    if not text:
        return []

    found: list[str] = []
    seen: set[str] = set()

    for match in _RAW_URL_REGEX.finditer(text):
        item = match.group(0).rstrip(_TRAILING_PUNCT)
        if item and item not in seen:
            seen.add(item)
            found.append(item)

    if include_mentions:
        for match in _TG_USERNAME_REGEX.finditer(text):
            mention = f"@{match.group(1)}"
            if mention not in seen:
                seen.add(mention)
                found.append(mention)

    return found


def extract_links_from_message(message: Message, include_mentions: bool = False) -> list[str]:
    """Extract links from both visible text/caption and hidden MessageEntityType.TEXT_LINK."""
    text = message.text or message.caption or ""
    entities = message.entities or message.caption_entities or []

    links: list[str] = []
    seen: set[str] = set()

    for ent in entities:
        if ent.type == MessageEntityType.TEXT_LINK and ent.url:
            clean = ent.url.strip().rstrip(_TRAILING_PUNCT)
            if clean and clean not in seen:
                seen.add(clean)
                links.append(clean)
        elif ent.type == MessageEntityType.URL and text:
            snippet = text[ent.offset : ent.offset + ent.length].strip().rstrip(_TRAILING_PUNCT)
            if snippet and snippet not in seen:
                seen.add(snippet)
                links.append(snippet)

    for item in extract_links_from_text(text, include_mentions=include_mentions):
        if item not in seen:
            seen.add(item)
            links.append(item)

    return links


def extract_links_from_csv_bytes(raw_bytes: bytes) -> list[str]:
    """Extract all URLs and @mentions across all columns of an uploaded CSV file."""
    decoded = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(decoded))
    results: list[str] = []
    seen: set[str] = set()

    for row in reader:
        for cell in row:
            for link in extract_links_from_text(cell, include_mentions=True):
                if link not in seen:
                    seen.add(link)
                    results.append(link)
    return results
