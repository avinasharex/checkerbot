from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


class ConfigError(RuntimeError):
    """Raised when required environment variables are missing or invalid."""


def _require_str(key: str) -> str:
    val = os.getenv(key, "").strip()
    if not val:
        raise ConfigError(f"Missing required environment variable: {key}")
    return val


def _require_int(key: str, default: int | None = None, min_val: int = 1) -> int:
    raw = os.getenv(key, "").strip()
    if not raw:
        if default is not None:
            return default
        raise ConfigError(f"Missing required integer environment variable: {key}")
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable {key} must be an integer, got: {raw!r}") from exc
    if parsed < min_val:
        raise ConfigError(f"Environment variable {key} must be >= {min_val}, got: {parsed}")
    return parsed


@dataclass(frozen=True, slots=True)
class Settings:
    bot_token: str
    api_id: int
    api_hash: str
    user_session_string: str | None

    developer_username: str
    start_banner_url: str

    alert_auto_delete_seconds: int
    url_cache_ttl_seconds: int
    max_concurrent_checks: int
    max_bulk_file_bytes: int
    max_bulk_urls: int
    request_timeout_seconds: int
    max_redirects: int

    database_path: Path
    virustotal_api_key: str | None
    google_safe_browsing_api_key: str | None
    log_level: str

    @classmethod
    def load(cls, env_file: str | None = ".env") -> Settings:
        if env_file:
            load_dotenv(env_file)

        db_path = Path(os.getenv("DATABASE_PATH", "data/bot.db").strip() or "data/bot.db")
        db_path.parent.mkdir(parents=True, exist_ok=True)

        user_session = os.getenv("USER_SESSION_STRING", "").strip() or None
        vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip() or None
        gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip() or None

        dev_user = os.getenv("DEVELOPER_USERNAME", "@devilXpms").strip() or "@devilXpms"
        if not dev_user.startswith("@"):
            dev_user = f"@{dev_user}"

        default_banner = (
            "https://images.unsplash.com/photo-1550751827-4bd374c3f58b"
            "?auto=format&fit=crop&w=1280&q=80"
        )
        banner_url = os.getenv("START_BANNER_URL", default_banner).strip() or default_banner

        return cls(
            bot_token=_require_str("BOT_TOKEN"),
            api_id=_require_int("API_ID", min_val=1),
            api_hash=_require_str("API_HASH"),
            user_session_string=user_session,
            developer_username=dev_user,
            start_banner_url=banner_url,
            alert_auto_delete_seconds=_require_int("ALERT_AUTO_DELETE_SECONDS", default=60, min_val=1),
            url_cache_ttl_seconds=_require_int("URL_CACHE_TTL_SECONDS", default=900, min_val=10),
            max_concurrent_checks=_require_int("MAX_CONCURRENT_CHECKS", default=10, min_val=1),
            max_bulk_file_bytes=_require_int("MAX_BULK_FILE_BYTES", default=2_097_152, min_val=1024),
            max_bulk_urls=_require_int("MAX_BULK_URLS", default=500, min_val=1),
            request_timeout_seconds=_require_int("REQUEST_TIMEOUT_SECONDS", default=10, min_val=2),
            max_redirects=_require_int("MAX_REDIRECTS", default=5, min_val=0),
            database_path=db_path,
            virustotal_api_key=vt_key,
            google_safe_browsing_api_key=gsb_key,
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )