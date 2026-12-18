from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiosqlite


@dataclass(slots=True)
class GroupSettings:
    chat_id: int
    dup_media_enabled: bool = True
    dup_link_enabled: bool = True
    exp_link_enabled: bool = True
    updated_at: int = 0


@dataclass(slots=True)
class InactiveUserRecord:
    user_id: int
    username: str | None
    full_name: str
    last_seen_at: int
    message_count: int


@dataclass(slots=True)
class SeenLinkRecord:
    normalized_url: str
    first_user_id: int
    first_message_id: int
    created_at: int


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;

CREATE TABLE IF NOT EXISTS group_settings (
    chat_id INTEGER PRIMARY KEY,
    dup_media_enabled INTEGER NOT NULL DEFAULT 1,
    dup_link_enabled INTEGER NOT NULL DEFAULT 1,
    exp_link_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS authorized_users (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    added_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (chat_id, user_id)
);

CREATE TABLE IF NOT EXISTS media_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    category TEXT NOT NULL, -- photo | video | document | audio | sticker_gif | link | dup_blocked | exp_blocked
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_media_logs_chat_time
    ON media_logs (chat_id, created_at);

CREATE TABLE IF NOT EXISTS seen_media (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    file_unique_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    first_user_id INTEGER NOT NULL,
    first_message_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_seen_media_chat_unique
    ON seen_media (chat_id, file_unique_id);

CREATE TABLE IF NOT EXISTS seen_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    normalized_url TEXT NOT NULL,
    first_user_id INTEGER NOT NULL,
    first_message_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_seen_links_chat_url
    ON seen_links (chat_id, normalized_url);

CREATE TABLE IF NOT EXISTS user_activity (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT,
    full_name TEXT NOT NULL,
    is_bot INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL,
    message_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (chat_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_user_activity_chat_last_seen
    ON user_activity (chat_id, last_seen_at);

CREATE TABLE IF NOT EXISTS url_cache (
    cache_key TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_url_cache_expires
    ON url_cache (expires_at);
"""


class Database:
    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def connect(self) -> None:
        self._conn = await aiosqlite.connect(self._db_path)
        self._conn.row_factory = aiosqlite.Row
        async with self._write_lock:
            await self._conn.executescript(SCHEMA_SQL)
            async with self._conn.execute("PRAGMA table_info(group_settings)") as cur:
                cols = {row["name"] for row in await cur.fetchall()}
            if "exp_link_enabled" not in cols:
                await self._conn.execute(
                    "ALTER TABLE group_settings ADD COLUMN exp_link_enabled INTEGER NOT NULL DEFAULT 1"
                )
            await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection is not initialized.")
        return self._conn

    # ------------------------------------------------------------------
    # Group Settings & Moderation Toggles (Default: All ON)
    # ------------------------------------------------------------------
    async def get_group_settings(self, chat_id: int) -> GroupSettings:
        async with self.conn.execute(
            "SELECT chat_id, dup_media_enabled, dup_link_enabled, exp_link_enabled, updated_at "
            "FROM group_settings WHERE chat_id = ?",
            (chat_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return GroupSettings(
                chat_id=chat_id,
                dup_media_enabled=True,
                dup_link_enabled=True,
                exp_link_enabled=True,
            )
        return GroupSettings(
            chat_id=row["chat_id"],
            dup_media_enabled=bool(row["dup_media_enabled"]),
            dup_link_enabled=bool(row["dup_link_enabled"]),
            exp_link_enabled=bool(row["exp_link_enabled"]),
            updated_at=row["updated_at"],
        )

    async def toggle_dup_media(self, chat_id: int) -> bool:
        current = await self.get_group_settings(chat_id)
        new_val = not current.dup_media_enabled
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO group_settings (chat_id, dup_media_enabled, dup_link_enabled, exp_link_enabled, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    dup_media_enabled = excluded.dup_media_enabled,
                    updated_at = excluded.updated_at
                """,
                (chat_id, int(new_val), int(current.dup_link_enabled), int(current.exp_link_enabled), now),
            )
            await self.conn.commit()
        return new_val

    async def toggle_dup_link(self, chat_id: int) -> bool:
        current = await self.get_group_settings(chat_id)
        new_val = not current.dup_link_enabled
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO group_settings (chat_id, dup_media_enabled, dup_link_enabled, exp_link_enabled, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    dup_link_enabled = excluded.dup_link_enabled,
                    updated_at = excluded.updated_at
                """,
                (chat_id, int(current.dup_media_enabled), int(new_val), int(current.exp_link_enabled), now),
            )
            await self.conn.commit()
        return new_val

    async def toggle_exp_link(self, chat_id: int) -> bool:
        current = await self.get_group_settings(chat_id)
        new_val = not current.exp_link_enabled
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO group_settings (chat_id, dup_media_enabled, dup_link_enabled, exp_link_enabled, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    exp_link_enabled = excluded.exp_link_enabled,
                    updated_at = excluded.updated_at
                """,
                (chat_id, int(current.dup_media_enabled), int(current.dup_link_enabled), int(new_val), now),
            )
            await self.conn.commit()
        return new_val

    async def toggle_all_dup(self, chat_id: int) -> bool:
        current = await self.get_group_settings(chat_id)
        new_val = not (
            current.dup_media_enabled and current.dup_link_enabled and current.exp_link_enabled
        )
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO group_settings (chat_id, dup_media_enabled, dup_link_enabled, exp_link_enabled, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    dup_media_enabled = excluded.dup_media_enabled,
                    dup_link_enabled = excluded.dup_link_enabled,
                    exp_link_enabled = excluded.exp_link_enabled,
                    updated_at = excluded.updated_at
                """,
                (chat_id, int(new_val), int(new_val), int(new_val), now),
            )
            await self.conn.commit()
        return new_val

    # ------------------------------------------------------------------
    # Group Authorized Users (/auth, /unauth)
    # ------------------------------------------------------------------
    async def authorize_user(self, chat_id: int, user_id: int, added_by: int) -> None:
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO authorized_users (chat_id, user_id, added_by, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chat_id, user_id) DO UPDATE SET
                    added_by = excluded.added_by,
                    created_at = excluded.created_at
                """,
                (chat_id, user_id, added_by, now),
            )
            await self.conn.commit()

    async def unauthorize_user(self, chat_id: int, user_id: int) -> bool:
        async with self._write_lock:
            cursor = await self.conn.execute(
                "DELETE FROM authorized_users WHERE chat_id = ? AND user_id = ?",
                (chat_id, user_id),
            )
            await self.conn.commit()
            return cursor.rowcount > 0

    async def is_authorized_user(self, chat_id: int, user_id: int) -> bool:
        async with self.conn.execute(
            "SELECT 1 FROM authorized_users WHERE chat_id = ? AND user_id = ? LIMIT 1",
            (chat_id, user_id),
        ) as cursor:
            return (await cursor.fetchone()) is not None

    # ------------------------------------------------------------------
    # Duplicate Media & Link Detection Storage
    # ------------------------------------------------------------------
    async def is_duplicate_media(
        self,
        chat_id: int,
        file_unique_id: str,
        fingerprint: str,
        exclude_message_id: int | None = None,
    ) -> bool:
        if exclude_message_id is not None:
            query = """
                SELECT 1 FROM seen_media
                WHERE chat_id = ? AND (file_unique_id = ? OR fingerprint = ?)
                  AND first_message_id != ?
                LIMIT 1
            """
            params: tuple[Any, ...] = (chat_id, file_unique_id, fingerprint, exclude_message_id)
        else:
            query = """
                SELECT 1 FROM seen_media
                WHERE chat_id = ? AND (file_unique_id = ? OR fingerprint = ?)
                LIMIT 1
            """
            params = (chat_id, file_unique_id, fingerprint)
        async with self.conn.execute(query, params) as cursor:
            return (await cursor.fetchone()) is not None

    async def record_seen_media(
        self,
        chat_id: int,
        file_unique_id: str,
        fingerprint: str,
        user_id: int,
        message_id: int,
    ) -> None:
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO seen_media (chat_id, file_unique_id, fingerprint, first_user_id, first_message_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (chat_id, file_unique_id, fingerprint, user_id, message_id, now),
            )
            await self.conn.commit()

    async def get_seen_link(
        self,
        chat_id: int,
        normalized_url: str,
        exclude_message_id: int | None = None,
    ) -> SeenLinkRecord | None:
        if exclude_message_id is not None:
            query = """
                SELECT normalized_url, first_user_id, first_message_id, created_at
                FROM seen_links
                WHERE chat_id = ? AND normalized_url = ? AND first_message_id != ?
                ORDER BY id ASC
                LIMIT 1
            """
            params: tuple[Any, ...] = (chat_id, normalized_url, exclude_message_id)
        else:
            query = """
                SELECT normalized_url, first_user_id, first_message_id, created_at
                FROM seen_links
                WHERE chat_id = ? AND normalized_url = ?
                ORDER BY id ASC
                LIMIT 1
            """
            params = (chat_id, normalized_url)
        async with self.conn.execute(query, params) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return SeenLinkRecord(
            normalized_url=row["normalized_url"],
            first_user_id=int(row["first_user_id"]),
            first_message_id=int(row["first_message_id"]),
            created_at=int(row["created_at"]),
        )

    async def is_duplicate_link(
        self,
        chat_id: int,
        normalized_url: str,
        exclude_message_id: int | None = None,
    ) -> bool:
        return (
            await self.get_seen_link(
                chat_id, normalized_url, exclude_message_id=exclude_message_id
            )
        ) is not None

    async def record_seen_links(
        self,
        chat_id: int,
        normalized_urls: list[str],
        user_id: int,
        message_id: int,
    ) -> None:
        if not normalized_urls:
            return
        now = int(time.time())
        async with self._write_lock:
            await self.conn.executemany(
                """
                INSERT INTO seen_links (chat_id, normalized_url, first_user_id, first_message_id, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                [(chat_id, url, user_id, message_id, now) for url in normalized_urls],
            )
            await self.conn.commit()

    # ------------------------------------------------------------------
    # Media & Link Statistics
    # ------------------------------------------------------------------
    async def log_media_events(
        self, chat_id: int, user_id: int, categories: list[str]
    ) -> None:
        if not categories:
            return
        now = int(time.time())
        async with self._write_lock:
            await self.conn.executemany(
                "INSERT INTO media_logs (chat_id, user_id, category, created_at) VALUES (?, ?, ?, ?)",
                [(chat_id, user_id, cat, now) for cat in categories],
            )
            await self.conn.commit()

    async def get_group_stats(
        self, chat_id: int, since_ts: int | None = None
    ) -> dict[str, Any]:
        params: list[Any] = [chat_id]
        time_clause = ""
        if since_ts is not None:
            time_clause = " AND created_at >= ?"
            params.append(since_ts)

        counts: dict[str, int] = {
            "photo": 0,
            "video": 0,
            "document": 0,
            "audio": 0,
            "sticker_gif": 0,
            "link": 0,
            "dup_blocked": 0,
            "exp_blocked": 0,
        }

        async with self.conn.execute(
            f"SELECT category, COUNT(*) AS cnt FROM media_logs WHERE chat_id = ?{time_clause} GROUP BY category",
            params,
        ) as cursor:
            async for row in cursor:
                cat = row["category"]
                if cat in counts:
                    counts[cat] = int(row["cnt"])

        top_contributors: list[dict[str, Any]] = []
        async with self.conn.execute(
            f"""
            SELECT m.user_id, COALESCE(u.full_name, CAST(m.user_id AS TEXT)) AS full_name,
                   u.username, COUNT(*) AS total
            FROM media_logs m
            LEFT JOIN user_activity u ON u.chat_id = m.chat_id AND u.user_id = m.user_id
            WHERE m.chat_id = ? AND m.category NOT IN ('dup_blocked', 'exp_blocked'){time_clause.replace('created_at', 'm.created_at')}
            GROUP BY m.user_id
            ORDER BY total DESC
            LIMIT 5
            """,
            params,
        ) as cursor:
            async for row in cursor:
                top_contributors.append(
                    {
                        "user_id": row["user_id"],
                        "full_name": row["full_name"],
                        "username": row["username"],
                        "total": int(row["total"]),
                    }
                )

        return {
            "counts": counts,
            "top_contributors": top_contributors,
        }

    # ------------------------------------------------------------------
    # User Activity & Inactive Member Queries
    # ------------------------------------------------------------------
    async def touch_user_activity(
        self,
        chat_id: int,
        user_id: int,
        username: str | None,
        full_name: str,
        is_bot: bool,
        increment_messages: int = 1,
    ) -> None:
        now = int(time.time())
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO user_activity (chat_id, user_id, username, full_name, is_bot, last_seen_at, message_count)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chat_id, user_id) DO UPDATE SET
                    username = excluded.username,
                    full_name = excluded.full_name,
                    is_bot = excluded.is_bot,
                    last_seen_at = excluded.last_seen_at,
                    message_count = user_activity.message_count + excluded.message_count
                """,
                (chat_id, user_id, username, full_name, int(is_bot), now, increment_messages),
            )
            await self.conn.commit()

    async def get_inactive_users(
        self, chat_id: int, days: int, exclude_user_ids: set[int]
    ) -> list[InactiveUserRecord]:
        cutoff = int(time.time()) - (days * 86400)
        async with self.conn.execute(
            """
            SELECT user_id, username, full_name, last_seen_at, message_count
            FROM user_activity
            WHERE chat_id = ? AND is_bot = 0 AND last_seen_at <= ?
            ORDER BY last_seen_at ASC
            """,
            (chat_id, cutoff),
        ) as cursor:
            results: list[InactiveUserRecord] = []
            async for row in cursor:
                uid = int(row["user_id"])
                if uid in exclude_user_ids:
                    continue
                results.append(
                    InactiveUserRecord(
                        user_id=uid,
                        username=row["username"],
                        full_name=row["full_name"],
                        last_seen_at=int(row["last_seen_at"]),
                        message_count=int(row["message_count"]),
                    )
                )
            return results

    async def remove_user_activity(self, chat_id: int, user_ids: list[int]) -> None:
        if not user_ids:
            return
        async with self._write_lock:
            await self.conn.executemany(
                "DELETE FROM user_activity WHERE chat_id = ? AND user_id = ?",
                [(chat_id, uid) for uid in user_ids],
            )
            await self.conn.commit()

    # ------------------------------------------------------------------
    # URL Result Cache (15-Minute TTL)
    # ------------------------------------------------------------------
    async def get_cached_url_result(self, cache_key: str) -> dict[str, Any] | None:
        now = int(time.time())
        async with self.conn.execute(
            "SELECT payload_json, expires_at FROM url_cache WHERE cache_key = ?",
            (cache_key,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        if int(row["expires_at"]) <= now:
            return None
        return json.loads(row["payload_json"])

    async def set_cached_url_result(
        self, cache_key: str, payload: dict[str, Any], ttl_seconds: int
    ) -> None:
        expires_at = int(time.time()) + ttl_seconds
        serialized = json.dumps(payload, ensure_ascii=False)
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO url_cache (cache_key, payload_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (cache_key, serialized, expires_at),
            )
            await self.conn.commit()

    async def purge_expired_cache(self) -> int:
        now = int(time.time())
        async with self._write_lock:
            cursor = await self.conn.execute(
                "DELETE FROM url_cache WHERE expires_at <= ?", (now,)
            )
            await self.conn.commit()
            return cursor.rowcount