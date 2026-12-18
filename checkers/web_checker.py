from __future__ import annotations

import asyncio
import base64
import logging
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

from config import Settings
from database.db import Database
from utils.ssrf import SSRFBlockedError, SafePinnedResolver, validate_hostname_ssrf
from utils.url_utils import normalize_url

logger = logging.getLogger(__name__)

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class WebURLChecker:
    """SSRF-safe HTTP/HTTPS redirect tracer, SSL inspector, and threat intelligence checker."""

    def __init__(self, settings: Settings, db: Database) -> None:
        self._settings = settings
        self._db = db
        self._connector = aiohttp.TCPConnector(
            resolver=SafePinnedResolver(),
            limit=settings.max_concurrent_checks * 2,
            ttl_dns_cache=60,
        )
        self._session = aiohttp.ClientSession(
            connector=self._connector,
            timeout=aiohttp.ClientTimeout(total=settings.request_timeout_seconds),
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )

    async def close(self) -> None:
        await self._session.close()

    async def inspect(self, raw_url: str, bypass_cache: bool = False) -> dict[str, Any]:
        candidate = raw_url.strip()
        if "://" not in candidate:
            candidate = f"https://{candidate}"

        cache_key = f"web:{normalize_url(candidate)}"
        if not bypass_cache:
            cached = await self._db.get_cached_url_result(cache_key)
            if cached is not None:
                cached_copy = dict(cached)
                cached_copy["input_url"] = raw_url
                cached_copy["cached"] = True
                return cached_copy

        started = time.perf_counter()
        current_url = candidate
        redirect_chain: list[str] = [current_url]
        status_code: int | None = None
        page_title: str | None = None
        error_msg: str | None = None
        is_valid = False

        try:
            for hop in range(self._settings.max_redirects + 1):
                parsed = urlparse(current_url)
                if parsed.scheme.lower() not in {"http", "https"}:
                    raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
                if not parsed.hostname:
                    raise ValueError("Missing hostname in URL")

                port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
                await validate_hostname_ssrf(parsed.hostname, port=port)

                async with self._session.get(current_url, allow_redirects=False) as resp:
                    status_code = resp.status
                    if status_code in REDIRECT_STATUSES:
                        location = resp.headers.get("Location")
                        if not location:
                            error_msg = f"HTTP {status_code} redirect without Location header"
                            break
                        if hop >= self._settings.max_redirects:
                            error_msg = f"Exceeded max redirects ({self._settings.max_redirects})"
                            break
                        current_url = urljoin(current_url, location)
                        redirect_chain.append(current_url)
                        continue

                    is_valid = 200 <= status_code < 400
                    content_type = resp.headers.get("Content-Type", "").lower()
                    if "text/html" in content_type or "application/xhtml" in content_type:
                        raw_chunk = await resp.content.read(131_072)
                        soup = BeautifulSoup(raw_chunk, "html.parser")
                        if soup.title and soup.title.string:
                            page_title = " ".join(soup.title.string.split())[:140]
                    break

        except SSRFBlockedError as exc:
            error_msg = str(exc)
            is_valid = False
        except asyncio.TimeoutError:
            error_msg = f"Request timed out after {self._settings.request_timeout_seconds}s"
            is_valid = False
        except aiohttp.ClientSSLError as exc:
            error_msg = f"SSL error: {exc}"
            is_valid = False
        except Exception as exc:
            error_msg = str(exc)[:180]
            is_valid = False

        ssl_valid = await self._check_ssl_certificate(current_url)
        threat_verdict = await self._check_threat_intel(current_url)
        latency_ms = round((time.perf_counter() - started) * 1000, 1)

        if threat_verdict.startswith("Malicious"):
            is_valid = False

        classification = (
            f"HTTP {status_code} OK"
            if is_valid and status_code is not None
            else (f"HTTP {status_code}" if status_code is not None else "Unreachable / Blocked")
        )

        result: dict[str, Any] = {
            "input_url": raw_url,
            "kind": "web",
            "is_valid": is_valid,
            "classification": classification,
            "final_url": current_url,
            "redirects": len(redirect_chain) - 1,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "title": page_title,
            "member_count": None,
            "approval_required": None,
            "ssl_valid": ssl_valid,
            "threat_verdict": threat_verdict,
            "error": error_msg,
            "cached": False,
        }

        await self._db.set_cached_url_result(
            cache_key, result, self._settings.url_cache_ttl_seconds
        )
        return result

    async def _check_ssl_certificate(self, url: str) -> bool | None:
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return None
        port = parsed.port or 443
        try:
            validated_ip = await validate_hostname_ssrf(parsed.hostname, port=port)
            ctx = ssl.create_default_context()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    validated_ip,
                    port,
                    ssl=ctx,
                    server_hostname=parsed.hostname,
                ),
                timeout=min(5.0, float(self._settings.request_timeout_seconds)),
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def _check_threat_intel(self, url: str) -> str:
        verdicts: list[str] = []

        if self._settings.google_safe_browsing_api_key:
            gsb = await self._query_google_safe_browsing(url)
            if gsb:
                verdicts.append(gsb)

        if self._settings.virustotal_api_key:
            vt = await self._query_virustotal(url)
            if vt:
                verdicts.append(vt)

        if not verdicts:
            return (
                "Not Configured"
                if not (
                    self._settings.google_safe_browsing_api_key
                    or self._settings.virustotal_api_key
                )
                else "Clean"
            )

        return " | ".join(verdicts)

    async def _query_google_safe_browsing(self, url: str) -> str | None:
        endpoint = (
            "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            f"?key={self._settings.google_safe_browsing_api_key}"
        )
        payload = {
            "client": {"clientId": "tg-guardian-bot", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            async with self._session.post(
                endpoint, json=payload, timeout=aiohttp.ClientTimeout(total=6)
            ) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json()
                matches = data.get("matches", [])
                if matches:
                    threat_type = matches[0].get("threatType", "THREAT")
                    return f"Malicious (GSB: {threat_type})"
                return "Clean (GSB)"
        except Exception as exc:
            logger.debug("Google Safe Browsing lookup error: %s", exc)
            return None

    async def _query_virustotal(self, url: str) -> str | None:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": self._settings.virustotal_api_key or ""}
        try:
            async with self._session.get(
                endpoint, headers=headers, timeout=aiohttp.ClientTimeout(total=6)
            ) as resp:
                if resp.status == 404:
                    return "Unrated (VT)"
                if resp.status != 200:
                    return None
                data = await resp.json()
                stats = (
                    data.get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                if malicious > 0:
                    return f"Malicious (VT: {malicious} engines)"
                if suspicious > 0:
                    return f"Suspicious (VT: {suspicious} engines)"
                return "Clean (VT)"
        except Exception as exc:
            logger.debug("VirusTotal lookup error: %s", exc)
            return None