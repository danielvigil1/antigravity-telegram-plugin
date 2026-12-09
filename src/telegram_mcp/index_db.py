"""Local SQLite + FTS5 message search index for antigravity-telegram-mcp."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .formatting import safe_truncate, to_utc_iso
from .paths import enforce_secure_file, ensure_secure_dir

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INT_RE = re.compile(r"^-?\d+$")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS chats (
    chat_id INTEGER PRIMARY KEY,
    title TEXT,
    username TEXT,
    chat_type TEXT,
    is_forum INTEGER DEFAULT 0,
    is_self INTEGER NOT NULL DEFAULT 0,
    archived INTEGER DEFAULT 0,
    folder_names_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    chat_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    topic_id INTEGER,
    date_utc TEXT,
    edit_date_utc TEXT,
    sender_id INTEGER,
    sender_name TEXT,
    sender_username TEXT,
    text TEXT NOT NULL DEFAULT '',
    links_text TEXT NOT NULL DEFAULT '',
    links_json TEXT NOT NULL DEFAULT '[]',
    cashtags_json TEXT NOT NULL DEFAULT '[]',
    fwd_from_name TEXT,
    fwd_orig_date_utc TEXT,
    reply_to_msg_id INTEGER,
    media_type TEXT,
    media_filename TEXT,
    reactions_json TEXT NOT NULL DEFAULT '[]',
    permalink TEXT,
    raw_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (chat_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_date ON messages(chat_id, date_utc);
CREATE INDEX IF NOT EXISTS idx_messages_date ON messages(date_utc);
CREATE INDEX IF NOT EXISTS idx_messages_sender_username ON messages(sender_username);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    text,
    sender_name,
    sender_username,
    fwd_from_name,
    media_filename,
    links_text,
    content='messages',
    content_rowid='rowid',
    tokenize="unicode61 tokenchars '$@#_-/'"
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(
        rowid, text, sender_name, sender_username, fwd_from_name, media_filename, links_text
    ) VALUES (
        new.rowid, new.text, new.sender_name, new.sender_username, new.fwd_from_name, new.media_filename, new.links_text
    );
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(
        messages_fts, rowid, text, sender_name, sender_username, fwd_from_name, media_filename, links_text
    ) VALUES (
        'delete', old.rowid, old.text, old.sender_name, old.sender_username, old.fwd_from_name, old.media_filename, old.links_text
    );
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(
        messages_fts, rowid, text, sender_name, sender_username, fwd_from_name, media_filename, links_text
    ) VALUES (
        'delete', old.rowid, old.text, old.sender_name, old.sender_username, old.fwd_from_name, old.media_filename, old.links_text
    );
    INSERT INTO messages_fts(
        rowid, text, sender_name, sender_username, fwd_from_name, media_filename, links_text
    ) VALUES (
        new.rowid, new.text, new.sender_name, new.sender_username, new.fwd_from_name, new.media_filename, new.links_text
    );
END;

CREATE TABLE IF NOT EXISTS sync_state (
    chat_id INTEGER PRIMARY KEY,
    high_water_msg_id INTEGER,
    low_water_msg_id INTEGER,
    last_sync_utc TEXT NOT NULL,
    total_synced INTEGER NOT NULL DEFAULT 0
);
"""


def _now_utc_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    return int(value)


def _normalize_username(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lstrip("@").strip()
    return cleaned or None


def _normalize_date_bound(value: str | datetime | None, *, end_of_day: bool) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if end_of_day and _DATE_ONLY_RE.fullmatch(cleaned):
            return f"{cleaned}T23:59:59Z"
    return to_utc_iso(value)


def _json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


class IndexDB:
    """Thread-safe local SQLite + FTS5 index for synchronized Telegram chats and messages."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        ensure_secure_dir(self.db_path.parent)
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(_SCHEMA_SQL)
        chat_cols = {
            str(row["name"])
            for row in self._conn.execute("PRAGMA table_info(chats)").fetchall()
        }
        if "is_self" not in chat_cols:
            self._conn.execute(
                "ALTER TABLE chats ADD COLUMN is_self INTEGER NOT NULL DEFAULT 0;"
            )
        self._conn.commit()
        self._enforce_permissions()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise sqlite3.ProgrammingError("IndexDB connection is closed.")
        return self._conn

    def _enforce_permissions(self) -> None:
        enforce_secure_file(self.db_path)
        enforce_secure_file(Path(f"{self.db_path}-wal"))
        enforce_secure_file(Path(f"{self.db_path}-shm"))

    def close(self) -> None:
        """Close the SQLite connection and ensure restrictive file permissions."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            self._enforce_permissions()

    def __enter__(self) -> IndexDB:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def upsert_chat(self, chat: dict[str, Any]) -> None:
        """Insert or update normalized chat metadata."""
        cid_raw = chat.get("chat_id", chat.get("id"))
        if cid_raw is None or isinstance(cid_raw, bool):
            raise ValueError("Chat dictionary must include a valid integer 'chat_id'.")
        chat_id = int(cid_raw)

        raw_folders = chat.get("folders") if "folders" in chat else chat.get("folder_names")
        folders = [str(f).strip() for f in (raw_folders or []) if f and str(f).strip()]
        updated_at = to_utc_iso(chat.get("updated_at")) or _now_utc_iso()

        params = (
            chat_id,
            str(chat["title"]) if chat.get("title") is not None else None,
            _normalize_username(chat.get("username")),
            str(chat.get("chat_type") or "dm"),
            1 if bool(chat.get("is_forum", False)) else 0,
            1 if bool(chat.get("is_self", False)) else 0,
            1 if bool(chat.get("archived", False)) else 0,
            json.dumps(folders, ensure_ascii=False),
            updated_at,
        )

        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO chats (
                        chat_id, title, username, chat_type, is_forum, is_self, archived, folder_names_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_id) DO UPDATE SET
                        title = excluded.title,
                        username = excluded.username,
                        chat_type = excluded.chat_type,
                        is_forum = excluded.is_forum,
                        is_self = excluded.is_self,
                        archived = excluded.archived,
                        folder_names_json = excluded.folder_names_json,
                        updated_at = excluded.updated_at
                    """,
                    params,
                )
            self._enforce_permissions()

    def _row_from_message(self, chat_id: int, msg: dict[str, Any]) -> tuple[Any, ...]:
        msg_id = int(msg["message_id"])
        reply_to = msg.get("reply_to") if isinstance(msg.get("reply_to"), dict) else {}
        topic_id = _normalize_optional_int(
            msg.get("topic_id") if msg.get("topic_id") is not None else reply_to.get("topic_id")
        )
        reply_to_msg_id = _normalize_optional_int(
            reply_to.get("message_id") if reply_to else msg.get("reply_to_msg_id")
        )

        sender = msg.get("sender") if isinstance(msg.get("sender"), dict) else {}
        sender_id = _normalize_optional_int(
            sender.get("id") if "id" in sender else msg.get("sender_id")
        )
        raw_sender_name = sender.get("name") if "name" in sender else msg.get("sender_name")
        sender_name = str(raw_sender_name) if raw_sender_name is not None else None
        raw_sender_user = (
            sender.get("username") if "username" in sender else msg.get("sender_username")
        )
        sender_username = _normalize_username(raw_sender_user)

        links = [str(item).strip() for item in (msg.get("links") or []) if item and str(item).strip()]
        cashtags = [
            str(item).strip() for item in (msg.get("cashtags") or []) if item and str(item).strip()
        ]
        reactions = msg.get("reactions") if isinstance(msg.get("reactions"), list) else []

        fwd = msg.get("forward") if isinstance(msg.get("forward"), dict) else {}
        raw_fwd_name = fwd.get("from_name") if fwd else msg.get("fwd_from_name")
        fwd_from_name = str(raw_fwd_name) if raw_fwd_name is not None else None
        fwd_orig_date_utc = to_utc_iso(
            fwd.get("orig_date_utc") if fwd else msg.get("fwd_orig_date_utc")
        )

        media = msg.get("media") if isinstance(msg.get("media"), dict) else {}
        media_type = media.get("type") if media else msg.get("media_type")
        if media_type is None and msg.get("poll"):
            media_type = "poll"
        media_filename = media.get("filename") if media else msg.get("media_filename")

        return (
            int(chat_id),
            msg_id,
            topic_id,
            to_utc_iso(msg.get("date_utc")),
            to_utc_iso(msg.get("edit_date_utc")),
            sender_id,
            sender_name,
            sender_username,
            str(msg.get("text") or ""),
            " ".join(links),
            json.dumps(links, ensure_ascii=False),
            json.dumps(cashtags, ensure_ascii=False),
            fwd_from_name,
            fwd_orig_date_utc,
            reply_to_msg_id,
            str(media_type) if media_type is not None else None,
            str(media_filename) if media_filename is not None else None,
            json.dumps(reactions, ensure_ascii=False),
            str(msg["permalink"]) if msg.get("permalink") is not None else None,
            json.dumps(msg, ensure_ascii=False, default=str),
        )

    def upsert_messages(self, chat_id: int, formatted_messages: list[dict[str, Any]]) -> int:
        """Batch-upsert formatted messages inside a transaction and return upserted count."""
        if not formatted_messages:
            return 0

        rows = [self._row_from_message(chat_id, msg) for msg in formatted_messages]
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.executemany(
                    """
                    INSERT INTO messages (
                        chat_id, message_id, topic_id, date_utc, edit_date_utc,
                        sender_id, sender_name, sender_username, text,
                        links_text, links_json, cashtags_json,
                        fwd_from_name, fwd_orig_date_utc, reply_to_msg_id,
                        media_type, media_filename, reactions_json, permalink, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_id, message_id) DO UPDATE SET
                        topic_id = excluded.topic_id,
                        date_utc = excluded.date_utc,
                        edit_date_utc = excluded.edit_date_utc,
                        sender_id = excluded.sender_id,
                        sender_name = excluded.sender_name,
                        sender_username = excluded.sender_username,
                        text = excluded.text,
                        links_text = excluded.links_text,
                        links_json = excluded.links_json,
                        cashtags_json = excluded.cashtags_json,
                        fwd_from_name = excluded.fwd_from_name,
                        fwd_orig_date_utc = excluded.fwd_orig_date_utc,
                        reply_to_msg_id = excluded.reply_to_msg_id,
                        media_type = excluded.media_type,
                        media_filename = excluded.media_filename,
                        reactions_json = excluded.reactions_json,
                        permalink = excluded.permalink,
                        raw_json = excluded.raw_json
                    """,
                    rows,
                )
            self._enforce_permissions()
        return len(rows)

    def get_sync_state(self, chat_id: int) -> dict[str, Any] | None:
        """Return sync checkpoint state for chat_id, or None if never synced."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT chat_id, high_water_msg_id, low_water_msg_id, last_sync_utc, total_synced
                FROM sync_state
                WHERE chat_id = ?
                """,
                (int(chat_id),),
            ).fetchone()
        if row is None:
            return None
        return {
            "chat_id": int(row["chat_id"]),
            "high_water_msg_id": row["high_water_msg_id"],
            "low_water_msg_id": row["low_water_msg_id"],
            "last_sync_utc": row["last_sync_utc"],
            "total_synced": int(row["total_synced"]),
        }

    def update_sync_state(
        self,
        chat_id: int,
        *,
        high_water_msg_id: int | None,
        low_water_msg_id: int | None,
        added_count: int = 0,
    ) -> dict[str, Any]:
        """Persist monotonic high/low water marks and exact indexed message count."""
        _ = added_count  # total_synced is derived directly from COUNT(*) to avoid drift
        cid = int(chat_id)
        now_utc = _now_utc_iso()

        with self._lock:
            conn = self._require_conn()
            with conn:
                existing = conn.execute(
                    "SELECT high_water_msg_id, low_water_msg_id FROM sync_state WHERE chat_id = ?",
                    (cid,),
                ).fetchone()
                prev_high = existing["high_water_msg_id"] if existing is not None else None
                prev_low = existing["low_water_msg_id"] if existing is not None else None

                high_candidates = [x for x in (prev_high, high_water_msg_id) if x is not None]
                low_candidates = [x for x in (prev_low, low_water_msg_id) if x is not None]
                merged_high = max(high_candidates) if high_candidates else None
                merged_low = min(low_candidates) if low_candidates else None

                count_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM messages WHERE chat_id = ?",
                    (cid,),
                ).fetchone()
                total_synced = int(count_row["cnt"]) if count_row is not None else 0

                conn.execute(
                    """
                    INSERT INTO sync_state (
                        chat_id, high_water_msg_id, low_water_msg_id, last_sync_utc, total_synced
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(chat_id) DO UPDATE SET
                        high_water_msg_id = excluded.high_water_msg_id,
                        low_water_msg_id = excluded.low_water_msg_id,
                        last_sync_utc = excluded.last_sync_utc,
                        total_synced = excluded.total_synced
                    """,
                    (cid, merged_high, merged_low, now_utc, total_synced),
                )
            self._enforce_permissions()

        return {
            "chat_id": cid,
            "high_water_msg_id": merged_high,
            "low_water_msg_id": merged_low,
            "last_sync_utc": now_utc,
            "total_synced": total_synced,
        }

    @staticmethod
    def sanitize_fts_query(raw_query: str) -> str:
        """Convert arbitrary/adversarial input into a syntax-safe FTS5 MATCH string."""
        if not isinstance(raw_query, str):
            return ""
        cleaned = raw_query.replace("\x00", "").strip()
        if not cleaned:
            return ""

        terms: list[str] = []
        n = len(cleaned)
        i = 0
        while i < n:
            if cleaned[i].isspace():
                i += 1
                continue
            if cleaned[i] == '"':
                close = cleaned.find('"', i + 1)
                if close != -1:
                    phrase = " ".join(cleaned[i + 1 : close].split())
                    if phrase:
                        escaped = phrase.replace('"', '""')
                        terms.append(f'"{escaped}"')
                    i = close + 1
                    continue
                # Unclosed quote: ignore stray quote character and tokenize the rest safely.
                i += 1
                continue

            start = i
            while i < n and not cleaned[i].isspace() and cleaned[i] != '"':
                i += 1
            token = cleaned[start:i].strip()
            if token:
                escaped = token.replace('"', '""')
                terms.append(f'"{escaped}"')

        return " ".join(terms)

    def _build_filter_clauses(
        self,
        *,
        chat_ids: list[int] | None,
        folder: str | None,
        from_user: str | None,
        since: str | None,
        until: str | None,
        has_media: bool | None,
        has_links: bool | None,
    ) -> tuple[list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if chat_ids is not None:
            unique_cids = list(dict.fromkeys(int(cid) for cid in chat_ids))
            placeholders = ", ".join("?" for _ in unique_cids)
            clauses.append(f"m.chat_id IN ({placeholders})")
            params.extend(unique_cids)

        if folder is not None and folder.strip():
            clauses.append(
                "EXISTS ("
                "SELECT 1 FROM json_each(COALESCE(c.folder_names_json, '[]')) AS je "
                "WHERE LOWER(je.value) = LOWER(?)"
                ")"
            )
            params.append(folder.strip())

        if from_user is not None and from_user.strip():
            user_clean = from_user.strip()
            handle = user_clean.lstrip("@").strip()
            if not handle:
                clauses.append("1 = 0")
            else:
                user_parts = [
                    "LOWER(COALESCE(m.sender_username, '')) = LOWER(?)",
                    "LOWER(COALESCE(m.sender_name, '')) IN (LOWER(?), LOWER(?))",
                ]
                params.extend([handle, user_clean, handle])
                if _INT_RE.fullmatch(handle):
                    user_parts.append("m.sender_id = ?")
                    params.append(int(handle))
                clauses.append("(" + " OR ".join(user_parts) + ")")

        since_iso = _normalize_date_bound(since, end_of_day=False)
        if since_iso is not None:
            clauses.append("m.date_utc >= ?")
            params.append(since_iso)

        until_iso = _normalize_date_bound(until, end_of_day=True)
        if until_iso is not None:
            clauses.append("m.date_utc <= ?")
            params.append(until_iso)

        if has_media is True:
            clauses.append("m.media_type IS NOT NULL AND m.media_type != ''")
        elif has_media is False:
            clauses.append("(m.media_type IS NULL OR m.media_type = '')")

        if has_links is True:
            clauses.append("m.links_text != ''")
        elif has_links is False:
            clauses.append("m.links_text = ''")

        return clauses, params

    @staticmethod
    def _format_search_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "chat_id": int(row["chat_id"]),
            "chat_title": row["chat_title"],
            "username": row["username"],
            "chat_type": row["chat_type"],
            "is_self": bool(row["is_self"]),
            "archived": bool(row["archived"]),
            "folders": _json_list(row["folder_names_json"]),
            "message_id": int(row["message_id"]),
            "topic_id": row["topic_id"],
            "date_utc": row["date_utc"],
            "edit_date_utc": row["edit_date_utc"],
            "sender_id": row["sender_id"],
            "sender_name": row["sender_name"],
            "sender_username": row["sender_username"],
            "fwd_from_name": row["fwd_from_name"],
            "fwd_orig_date_utc": row["fwd_orig_date_utc"],
            "reply_to_msg_id": row["reply_to_msg_id"],
            "media_type": row["media_type"],
            "media_filename": row["media_filename"],
            "links": _json_list(row["links_json"]),
            "cashtags": _json_list(row["cashtags_json"]),
            "reactions": _json_list(row["reactions_json"]),
            "permalink": row["permalink"],
            "text": row["text"],
            "snippet": row["snippet"],
            "rank": float(row["rank"]) if row["rank"] is not None else None,
        }

    def search(
        self,
        query: str = "",
        *,
        chat_ids: list[int] | None = None,
        folder: str | None = None,
        from_user: str | None = None,
        since: str | None = None,
        until: str | None = None,
        has_media: bool | None = None,
        has_links: bool | None = None,
        limit: int = 40,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Search indexed messages with FTS5 and/or structured metadata filters."""
        if (chat_ids is not None and len(chat_ids) == 0) or limit <= 0:
            return []
        safe_offset = max(0, int(offset))

        clauses, filter_params = self._build_filter_clauses(
            chat_ids=chat_ids,
            folder=folder,
            from_user=from_user,
            since=since,
            until=until,
            has_media=has_media,
            has_links=has_links,
        )

        raw_stripped = query.replace("\x00", "").strip() if isinstance(query, str) else ""
        if not raw_stripped:
            if not clauses:
                return []
            where_sql = " WHERE " + " AND ".join(clauses)
            sql = f"""
                SELECT
                    m.chat_id,
                    c.title AS chat_title,
                    c.username AS username,
                    c.chat_type AS chat_type,
                    COALESCE(c.is_self, 0) AS is_self,
                    COALESCE(c.archived, 0) AS archived,
                    COALESCE(c.folder_names_json, '[]') AS folder_names_json,
                    m.message_id,
                    m.topic_id,
                    m.date_utc,
                    m.edit_date_utc,
                    m.sender_id,
                    m.sender_name,
                    m.sender_username,
                    m.fwd_from_name,
                    m.fwd_orig_date_utc,
                    m.reply_to_msg_id,
                    m.media_type,
                    m.media_filename,
                    m.links_json,
                    m.cashtags_json,
                    m.reactions_json,
                    m.permalink,
                    m.text,
                    NULL AS snippet,
                    NULL AS rank
                FROM messages m
                LEFT JOIN chats c ON c.chat_id = m.chat_id
                {where_sql}
                ORDER BY m.date_utc DESC, m.message_id DESC
                LIMIT ? OFFSET ?
            """
            with self._lock:
                conn = self._require_conn()
                rows = conn.execute(sql, [*filter_params, int(limit), safe_offset]).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                formatted = self._format_search_row(row)
                formatted["snippet"] = safe_truncate(formatted["text"], 200)[0]
                out.append(formatted)
            return out

        fts_query = self.sanitize_fts_query(raw_stripped)
        if not fts_query:
            return []

        all_clauses = ["messages_fts MATCH ?", *clauses]
        where_sql = " WHERE " + " AND ".join(all_clauses)
        sql = f"""
            SELECT
                m.chat_id,
                c.title AS chat_title,
                c.username AS username,
                c.chat_type AS chat_type,
                COALESCE(c.is_self, 0) AS is_self,
                COALESCE(c.archived, 0) AS archived,
                COALESCE(c.folder_names_json, '[]') AS folder_names_json,
                m.message_id,
                m.topic_id,
                m.date_utc,
                m.edit_date_utc,
                m.sender_id,
                m.sender_name,
                m.sender_username,
                m.fwd_from_name,
                m.fwd_orig_date_utc,
                m.reply_to_msg_id,
                m.media_type,
                m.media_filename,
                m.links_json,
                m.cashtags_json,
                m.reactions_json,
                m.permalink,
                m.text,
                snippet(messages_fts, -1, '[', ']', '…', 20) AS snippet,
                bm25(messages_fts) AS rank
            FROM messages_fts
            JOIN messages m ON m.rowid = messages_fts.rowid
            LEFT JOIN chats c ON c.chat_id = m.chat_id
            {where_sql}
            ORDER BY rank ASC, m.date_utc DESC, m.message_id DESC
            LIMIT ? OFFSET ?
        """
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(sql, [fts_query, *filter_params, int(limit), safe_offset]).fetchall()
        return [self._format_search_row(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        """Return index database statistics and per-chat sync summaries."""
        with self._lock:
            conn = self._require_conn()
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_messages,
                    MIN(date_utc) AS oldest_date_utc,
                    MAX(date_utc) AS newest_date_utc
                FROM messages
                """
            ).fetchone()
            chat_rows = conn.execute(
                """
                WITH msg_agg AS (
                    SELECT
                        chat_id,
                        COUNT(*) AS message_count,
                        MIN(date_utc) AS oldest_date_utc,
                        MAX(date_utc) AS newest_date_utc
                    FROM messages
                    GROUP BY chat_id
                ),
                all_cids AS (
                    SELECT chat_id FROM chats
                    UNION
                    SELECT chat_id FROM sync_state
                    UNION
                    SELECT chat_id FROM msg_agg
                )
                SELECT
                    a.chat_id,
                    c.title,
                    c.username,
                    c.chat_type,
                    COALESCE(c.is_self, 0) AS is_self,
                    COALESCE(c.archived, 0) AS archived,
                    COALESCE(c.folder_names_json, '[]') AS folder_names_json,
                    COALESCE(m.message_count, 0) AS message_count,
                    m.oldest_date_utc,
                    m.newest_date_utc,
                    s.high_water_msg_id,
                    s.low_water_msg_id,
                    s.last_sync_utc,
                    COALESCE(s.total_synced, m.message_count, 0) AS total_synced
                FROM all_cids a
                LEFT JOIN chats c ON c.chat_id = a.chat_id
                LEFT JOIN msg_agg m ON m.chat_id = a.chat_id
                LEFT JOIN sync_state s ON s.chat_id = a.chat_id
                ORDER BY
                    COALESCE(m.newest_date_utc, '') DESC,
                    COALESCE(s.last_sync_utc, '') DESC,
                    COALESCE(m.message_count, 0) DESC,
                    a.chat_id ASC
                """
            ).fetchall()

        db_size_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        chats = [
            {
                "chat_id": int(row["chat_id"]),
                "title": row["title"],
                "username": row["username"],
                "chat_type": row["chat_type"],
                "is_self": bool(row["is_self"]),
                "archived": bool(row["archived"]),
                "folders": _json_list(row["folder_names_json"]),
                "message_count": int(row["message_count"]),
                "oldest_date_utc": row["oldest_date_utc"],
                "newest_date_utc": row["newest_date_utc"],
                "high_water_msg_id": row["high_water_msg_id"],
                "low_water_msg_id": row["low_water_msg_id"],
                "last_sync_utc": row["last_sync_utc"],
                "total_synced": int(row["total_synced"]),
            }
            for row in chat_rows
        ]
        return {
            "db_path": str(self.db_path),
            "db_size_bytes": db_size_bytes,
            "total_chats": len(chats),
            "total_messages": int(totals["total_messages"]) if totals is not None else 0,
            "oldest_date_utc": totals["oldest_date_utc"] if totals is not None else None,
            "newest_date_utc": totals["newest_date_utc"] if totals is not None else None,
            "chats": chats,
        }

    def prune_chat(self, chat_id: int) -> int:
        """Delete all indexed messages and sync state for chat_id; return deleted message count."""
        cid = int(chat_id)
        with self._lock:
            conn = self._require_conn()
            with conn:
                cur = conn.execute("DELETE FROM messages WHERE chat_id = ?", (cid,))
                deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                conn.execute("DELETE FROM sync_state WHERE chat_id = ?", (cid,))
            self._enforce_permissions()
        return deleted

    def vacuum(self) -> None:
        """Compact the SQLite database file and re-enforce restrictive file permissions."""
        with self._lock:
            conn = self._require_conn()
            if conn.in_transaction:
                conn.commit()
            conn.execute("VACUUM")
            self._enforce_permissions()
