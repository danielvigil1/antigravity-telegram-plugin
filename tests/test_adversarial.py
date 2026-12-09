"""Adversarial security, boundary, concurrency, and failure-mode tests for antigravity-telegram-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from telegram_mcp import cli
from telegram_mcp.client import TelethonBackend
from telegram_mcp.config import (
    ConfigurationError,
    CredentialsConfig,
    EntityResolutionError,
    NotAuthenticatedError,
    PolicyConfig,
    PolicyViolationError,
    SafetyMode,
    TelegramMCPError,
    load_credentials,
    load_policy,
    save_credentials,
    save_policy,
)
from telegram_mcp.formatting import format_chat, format_message
from telegram_mcp.index_db import IndexDB
from telegram_mcp.policy import PolicyEngine
from telegram_mcp.server import build_server
from telegram_mcp.service import TelegramService


def _assert_fts_integrity(db: IndexDB) -> None:
    conn = db._require_conn()
    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")


async def _call_mcp(session: Any, tool_name: str, args: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    res = await session.call_tool(tool_name, args)
    payload = json.loads(res.content[0].text)
    return bool(res.isError), payload


# ---------------------------------------------------------------------------
# 1. FTS5 syntax injection & SQL injection across IndexDB, Service, MCP
# ---------------------------------------------------------------------------

ADVERSARIAL_FTS_QUERIES = [
    '"unclosed',
    '"unclosed quote $BTC',
    "OR NOT * NEAR()",
    "AND OR NOT",
    "a:b",
    "text:secret",
    "^foo",
    '""',
    '"""',
    "\x00",
    "foo\x00bar",
    "'; DROP TABLE messages; --",
    '" OR 1=1; DROP TABLE chats; --',
    "***",
    "((()))",
    "NEAR(a b, 5)",
    "+must -exclude {col}:val",
    '1; ATTACH DATABASE "/tmp/pwn.db" AS pwn; --',
]


class TestFTS5AndSQLInjection:
    def _seed_db(self, db_path: Path) -> IndexDB:
        db = IndexDB(db_path)
        db.upsert_chat(
            format_chat(
                {
                    "chat_id": 3001,
                    "title": "Alice Desk",
                    "username": "alice_desk",
                    "chat_type": "dm",
                    "folders": ["Trading"],
                }
            )
        )
        msg = format_message(
            {
                "id": 10,
                "message": "Funding on $BTC looks positive; OR NOT * NEAR() ^foo a:b",
                "date": datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
                "sender": {"id": 3001, "first_name": "Alice Desk", "username": "alice_desk"},
            },
            chat_id=3001,
            chat_title="Alice Desk",
            chat_username="alice_desk",
        )
        db.upsert_messages(3001, [msg])
        return db

    @pytest.mark.parametrize("payload", ADVERSARIAL_FTS_QUERIES)
    def test_index_db_search_blocks_fts5_and_sql_injection(self, tmp_path: Path, payload: str) -> None:
        with self._seed_db(tmp_path / "index.sqlite") as db:
            res = db.search(payload)
            assert isinstance(res, list)
            # Also try injecting via from_user and folder filter parameters
            res_filter = db.search("$BTC", from_user=payload, folder=payload)
            assert isinstance(res_filter, list)
            # Tables and indexed rows must survive untouched
            assert len(db.search("$BTC")) == 1
            assert db.stats()["total_messages"] == 1
            _assert_fts_integrity(db)

    @pytest.mark.parametrize("payload", ADVERSARIAL_FTS_QUERIES)
    async def test_service_and_mcp_search_index_handle_injection_safely(
        self, make_service, payload: str
    ) -> None:
        svc = make_service()
        await svc.sync_index(folder="Trading", days=14)
        baseline_btc_hits = len(svc.index_db.search("$BTC"))
        assert baseline_btc_hits >= 5

        # Direct TelegramService.search_index
        if payload == "\x00":
            # Stripping \x00 leaves an empty query with no filters -> either ValueError or empty ok=True
            try:
                svc_res = await svc.search_index(payload)
                assert svc_res["ok"] is True
                assert svc_res["hits"] == []
            except ValueError:
                pass
        else:
            svc_res = await svc.search_index(payload)
            assert svc_res["ok"] is True
            assert isinstance(svc_res["hits"], list)

        # Through FastMCP server wrapper
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            is_err, mcp_res = await _call_mcp(session, "telegram_search_index", {"query": payload})
            assert not is_err
            if payload == "\x00" and not mcp_res.get("ok"):
                assert mcp_res["error_type"] == "invalid_input"
            else:
                assert mcp_res["ok"] is True
                assert isinstance(mcp_res["hits"], list)

            # Live search tool should also not crash on adversarial query strings
            if payload.strip() and payload != "\x00":
                is_err2, live_res = await _call_mcp(session, "telegram_search_messages", {"query": payload})
                assert not is_err2
                assert live_res["ok"] is True

        # Index integrity and original rows remain intact
        assert len(svc.index_db.search("$BTC")) == baseline_btc_hits
        _assert_fts_integrity(svc.index_db)


# ---------------------------------------------------------------------------
# 2. Download path traversal, symlinks, null bytes, evil remote filenames
# ---------------------------------------------------------------------------


class TestDownloadPathTraversal:
    @pytest.mark.parametrize(
        "bad_output",
        [
            "../../.ssh/id_rsa",
            "../credentials.json",
            "../policy.json",
            "../index.sqlite",
            "../telegram.session",
            "telegram.session",
            "telegram.session-wal",
            "telegram.session-journal",
            "credentials.json",
            "CREDENTIALS.JSON",
            "policy.json",
            "index.sqlite",
            "/etc/passwd",
            "/private/etc/passwd",
            "/ETC/passwd",
            "~/.ssh/id_rsa",
            str(Path.home() / ".ssh" / "id_rsa"),
            str(Path.home() / ".SSH" / "id_rsa"),
            "/usr/local/evil.png",
            "/System/Library/evil.png",
            "bad\x00name.png",
            "sub/../../escape.png",
            "sub\\..\\..\\escape.png",
            "chart.png\x00.jpg",
        ],
    )
    def test_validate_download_path_rejects_traversal_and_sensitive_targets(
        self, tmp_path: Path, bad_output: str
    ) -> None:
        data_dir = tmp_path / "tg_data"
        downloads_dir = data_dir / "downloads"
        downloads_dir.mkdir(parents=True)
        engine = PolicyEngine(PolicyConfig())

        with pytest.raises(PolicyViolationError):
            engine.validate_download_path(bad_output, "chart.png", downloads_dir)

    def test_validate_download_path_blocks_data_dir_writes_and_symlinks(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "tg_data"
        downloads_dir = data_dir / "downloads"
        outside_dir = tmp_path / "outside"
        downloads_dir.mkdir(parents=True)
        outside_dir.mkdir(parents=True)
        (outside_dir / "secret.txt").write_text("do-not-overwrite", encoding="utf-8")

        engine = PolicyEngine(PolicyConfig())

        # Any direct path inside data_dir outside downloads/ must be rejected
        for target in (
            str(data_dir / "telegram.session"),
            str(data_dir / "credentials.json"),
            str(data_dir / "arbitrary_file.bin"),
            str(downloads_dir / "telegram.session"),
        ):
            with pytest.raises(PolicyViolationError):
                engine.validate_download_path(target, "chart.png", downloads_dir)

        # Symlink inside downloads/ pointing to directory outside downloads/
        symlink_dir = downloads_dir / "escape_dir"
        symlink_dir.symlink_to(outside_dir)
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path("escape_dir/pwned.png", "chart.png", downloads_dir)
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path("escape_dir", "chart.png", downloads_dir)

        # Symlink inside downloads/ pointing directly to a file outside downloads/
        symlink_file = downloads_dir / "escape_file.png"
        symlink_file.symlink_to(outside_dir / "secret.txt")
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path("escape_file.png", "chart.png", downloads_dir)

        # Pre-planted symlink matching default_filename when output_path=None
        default_symlink = downloads_dir / "hype_oi_chart.png"
        default_symlink.symlink_to(outside_dir / "secret.txt")
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path(None, "hype_oi_chart.png", downloads_dir)

        # Symlink outside downloads/ pointing into ~/.ssh
        ssh_target = Path.home() / ".ssh" / "id_rsa"
        outside_ssh_link = tmp_path / "link_to_ssh"
        outside_ssh_link.symlink_to(ssh_target)
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path(str(outside_ssh_link), "chart.png", downloads_dir)

    async def test_evil_remote_filename_cannot_escape_when_output_path_is_none(
        self, make_service, fake_backend, tmp_path: Path
    ) -> None:
        svc = make_service()
        # Inject evil remote filenames into message media
        for idx, evil_name in enumerate(
            [
                "../../outside.png",
                "..\\..\\outside_win.png",
                "/etc/passwd",
                "evil\x00.png",
                "..",
            ],
            start=500,
        ):
            fake_backend.messages[3001].append(
                {
                    "message_id": idx,
                    "chat_id": 3001,
                    "chat_title": "Alice Desk",
                    "topic_id": None,
                    "date_utc": "2026-12-09T11:50:00Z",
                    "edit_date_utc": None,
                    "sender": {"id": 3001, "name": "Alice Desk", "username": "alice_desk", "is_bot": False},
                    "text": "evil filename attachment",
                    "text_truncated": False,
                    "full_text_length": 24,
                    "links": [],
                    "cashtags": [],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": None,
                    "forward": None,
                    "media": {
                        "type": "document",
                        "mime_type": "image/png",
                        "filename": evil_name,
                        "size_bytes": 1024,
                    },
                    "poll": None,
                    "reactions": [],
                    "grouped_id": None,
                    "views": None,
                    "forwards_count": None,
                    "permalink": None,
                }
            )
            res = await svc.download_media(3001, idx, output_path=None)
            assert res["ok"] is True
            saved = Path(res["path"]).resolve()
            downloads_resolved = svc.downloads_dir.resolve()
            assert saved.is_relative_to(downloads_resolved)
            assert saved.parent == downloads_resolved

        assert not (tmp_path / "outside.png").exists()
        assert not (svc.downloads_dir.parent / "outside.png").exists()

    async def test_mcp_download_media_rejects_traversal(self, make_service) -> None:
        svc = make_service()
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            for bad in ("../../.ssh/id_rsa", "../credentials.json", "telegram.session", "/etc/passwd", "a\x00b.png"):
                is_err, payload = await _call_mcp(
                    session,
                    "telegram_download_media",
                    {"chat": -1002001, "message_id": 101, "output_path": bad},
                )
                assert not is_err
                assert payload["ok"] is False
                assert payload["error_type"] == "policy_violation"


# ---------------------------------------------------------------------------
# 3. Oversized media & non-downloadable media types (webpage / poll / size=None)
# ---------------------------------------------------------------------------


class TestMediaDownloadLimits:
    async def test_oversized_media_precheck_boundary_and_mcp(
        self, make_service, fake_backend
    ) -> None:
        svc = make_service(PolicyConfig(max_media_download_mb=1))
        limit_bytes = 1 * 1024 * 1024

        # Exact max_bytes + 1 blocked
        fake_backend.messages[3001].append(
            {
                "message_id": 601,
                "chat_id": 3001,
                "chat_title": "Alice Desk",
                "topic_id": None,
                "date_utc": "2026-12-09T11:51:00Z",
                "edit_date_utc": None,
                "sender": {"id": 3001, "name": "Alice Desk", "username": "alice_desk", "is_bot": False},
                "text": "too big",
                "text_truncated": False,
                "full_text_length": 7,
                "links": [],
                "cashtags": [],
                "hashtags": [],
                "mentions": [],
                "reply_to": None,
                "forward": None,
                "media": {"type": "document", "mime_type": "application/octet-stream", "filename": "over.bin", "size_bytes": limit_bytes + 1},
                "poll": None,
                "reactions": [],
                "grouped_id": None,
                "views": None,
                "forwards_count": None,
                "permalink": None,
            }
        )
        with pytest.raises(PolicyViolationError):
            await svc.download_media(3001, 601)

        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            is_err, payload = await _call_mcp(
                session,
                "telegram_download_media",
                {"chat": -1002002, "message_id": 50},  # 80 MB > 1 MB
            )
            assert not is_err
            assert payload["ok"] is False
            assert payload["error_type"] == "policy_violation"

    async def test_unknown_size_none_enforced_during_and_after_telethon_download(
        self, tmp_path: Path
    ) -> None:
        data_dir = tmp_path / "tg_data"
        data_dir.mkdir(parents=True)
        creds_path = data_dir / "credentials.json"
        save_credentials(CredentialsConfig(api_id=12345, api_hash="1234567890abcdef"), creds_path)
        session_file = data_dir / "telegram.session"
        session_file.write_bytes(b"SQLite format 3\x00")

        backend = TelethonBackend(
            credentials_path=creds_path,
            session_path=data_dir / "telegram",
            policy=PolicyConfig(max_media_download_mb=1),
        )

        # Fake Telethon client with msg.file.size = None
        class _FakeClient:
            def __init__(self, mode: str) -> None:
                self.mode = mode

            def is_connected(self) -> bool:
                return True

            async def disconnect(self) -> None:
                return None

            async def get_messages(self, entity: Any, ids: int) -> Any:
                return SimpleNamespace(
                    id=ids,
                    media=SimpleNamespace(document=SimpleNamespace(size=None, mime_type="application/octet-stream", attributes=[])),
                    file=SimpleNamespace(size=None, mime_type="application/octet-stream"),
                    message="unknown size file",
                    date=datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
                    sender=None,
                    sender_id=3001,
                )

            async def download_media(self, msg: Any, file: str, progress_callback: Any = None) -> str:
                if self.mode == "abort_progress":
                    progress_callback(2 * 1024 * 1024, 2 * 1024 * 1024)
                    return file
                # mode == "write_oversized": bypass progress_callback and write > max_bytes on disk
                Path(file).write_bytes(b"X" * (1024 * 1024 + 100))
                return file

        backend._me = SimpleNamespace(id=9999, first_name="Trader", last_name="One", username="trader_one", bot=False)
        backend._me_id = 9999
        backend._entities_by_id[3001] = SimpleNamespace(id=3001, first_name="Alice", username="alice_desk")

        target = data_dir / "downloads" / "unknown_size.bin"

        # Case A: progress callback sees > max_bytes
        backend._client = _FakeClient("abort_progress")  # type: ignore[assignment]
        with pytest.raises(PolicyViolationError):
            await backend.download_media(3001, 10, target, max_bytes=1024 * 1024)
        assert not target.exists()
        assert list((data_dir / "downloads").glob("*.part")) == []

        # Case B: actual file written exceeds max_bytes without progress callback firing
        backend._client = _FakeClient("write_oversized")  # type: ignore[assignment]
        with pytest.raises(PolicyViolationError):
            await backend.download_media(3001, 10, target, max_bytes=1024 * 1024)
        assert not target.exists()
        assert list((data_dir / "downloads").glob("*.part")) == []

    async def test_webpage_and_poll_media_rejected_as_no_media(
        self, make_service, fake_backend
    ) -> None:
        svc = make_service()
        # Message 202 in -1002001 is a poll (`{"type": "poll"}`)
        with pytest.raises(TelegramMCPError) as poll_exc:
            await svc.download_media(-1002001, 202)
        assert poll_exc.value.error_type == "no_media"

        # Webpage preview message (`{"type": "webpage", ...}`)
        fake_backend.messages[3001].append(
            {
                "message_id": 602,
                "chat_id": 3001,
                "chat_title": "Alice Desk",
                "topic_id": None,
                "date_utc": "2026-12-09T11:52:00Z",
                "edit_date_utc": None,
                "sender": {"id": 3001, "name": "Alice Desk", "username": "alice_desk", "is_bot": False},
                "text": "Check https://example.com",
                "text_truncated": False,
                "full_text_length": 25,
                "links": ["https://example.com"],
                "cashtags": [],
                "hashtags": [],
                "mentions": [],
                "reply_to": None,
                "forward": None,
                "media": {
                    "type": "webpage",
                    "webpage": {"url": "https://example.com", "title": "Example", "site_name": "Example", "description": "Desc"},
                },
                "poll": None,
                "reactions": [],
                "grouped_id": None,
                "views": None,
                "forwards_count": None,
                "permalink": None,
            }
        )
        with pytest.raises(TelegramMCPError) as wp_exc:
            await svc.download_media(3001, 602)
        assert wp_exc.value.error_type == "no_media"


# ---------------------------------------------------------------------------
# 4. Corrupted policy.json (fail closed + status() still clean)
# ---------------------------------------------------------------------------


CORRUPTED_POLICY_PAYLOADS: list[bytes] = [
    b"{not valid json",
    b"",
    b"[]",
    b"null",
    b"123",
    b'"read_only"',
    b'{"mode": "read_only", "unknown_key": true}',
    b'{"mode": 123}',
    b'{"mode": "super_admin"}',
    b'{"include_dms": "yes"}',
    b'{"include_bots": 1}',
    b'{"allow_chats": "3001"}',
    b'{"allow_chats": [true]}',
    b'{"max_media_download_mb": true}',
    b'{"max_media_download_mb": 0}',
    b'{"flood_wait_auto_sleep_sec": -1}',
    b'{"default_max_chars": 10}',
    b"\xff\xfe\x00\x80",  # invalid UTF-8 bytes
]


class TestCorruptedPolicy:
    @pytest.mark.parametrize("raw_bytes", CORRUPTED_POLICY_PAYLOADS)
    async def test_corrupted_policy_fails_closed_everywhere_and_status_reports_error(
        self, make_service, raw_bytes: bytes
    ) -> None:
        svc = make_service()
        assert svc.policy_path is not None
        svc.policy_path.write_bytes(raw_bytes)

        with pytest.raises(ConfigurationError):
            load_policy(svc.policy_path)

        # Service methods must refuse access rather than silently allowing
        for call in (
            svc.list_folders(),
            svc.list_chats(),
            svc.get_chat_info(3001),
            svc.list_forum_topics(-1002001),
            svc.get_unread_summary(),
            svc.get_messages(3001),
            svc.get_message_context(-1002001, 102),
            svc.get_message_thread(-1002001, 102),
            svc.get_message_by_link("https://t.me/macro_perps/10/102"),
            svc.get_pinned_messages(-1002001),
            svc.list_participants(-1002001),
            svc.search_messages("$BTC"),
            svc.sync_index(folder="Trading"),
            svc.search_index("$BTC"),
            svc.index_stats(),
            svc.download_media(-1002001, 101),
            svc.list_drafts(),
            svc.save_draft(3001, "hello"),
            svc.send_message(3001, "hello"),
        ):
            with pytest.raises(ConfigurationError):
                await call

        # status() must still return cleanly reporting policy_error
        st = await svc.status()
        assert st["ok"] is True
        assert st["policy"] is None
        assert st["policy_error"]
        assert any("policy.json" in step for step in st["next_steps"])

        # MCP tools return structured errors while telegram_status returns ok=True + policy_error
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            is_err, st_mcp = await _call_mcp(session, "telegram_status", {})
            assert not is_err
            assert st_mcp["ok"] is True
            assert st_mcp["policy_error"]

            is_err2, chats_mcp = await _call_mcp(session, "telegram_list_chats", {})
            assert not is_err2
            assert chats_mcp["ok"] is False
            assert chats_mcp["error_type"] == "configuration_error"


# ---------------------------------------------------------------------------
# 5. Corrupted credentials.json + partial env vars + secret redaction
# ---------------------------------------------------------------------------


class TestCredentialsAndSecrets:
    def test_repr_and_str_never_expose_api_hash_or_phone(self) -> None:
        secret_hash = "SUPER_SECRET_API_HASH_9876543210"
        secret_phone = "+15558675309"
        creds = CredentialsConfig(api_id=123456, api_hash=secret_hash, phone=secret_phone)
        assert secret_hash not in repr(creds)
        assert secret_phone not in repr(creds)
        assert secret_hash not in str(creds)
        assert secret_phone not in str(creds)

    def test_partial_and_invalid_env_vars_fail_without_leaking_hash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_hash = "TOP_SECRET_HASH_XYZ_999999"
        creds_path = tmp_path / "credentials.json"

        # TELEGRAM_API_ID without TELEGRAM_API_HASH
        monkeypatch.setenv("TELEGRAM_API_ID", "12345")
        monkeypatch.delenv("TELEGRAM_API_HASH", raising=False)
        with pytest.raises(ConfigurationError):
            load_credentials(creds_path)

        # TELEGRAM_API_HASH without TELEGRAM_API_ID
        monkeypatch.delenv("TELEGRAM_API_ID", raising=False)
        monkeypatch.setenv("TELEGRAM_API_HASH", secret_hash)
        with pytest.raises(ConfigurationError) as exc_info:
            load_credentials(creds_path)
        assert secret_hash not in str(exc_info.value)
        assert secret_hash not in json.dumps(exc_info.value.to_dict())

        # Invalid TELEGRAM_API_ID with valid TELEGRAM_API_HASH
        for bad_id in ("not_int", "0", "-42"):
            monkeypatch.setenv("TELEGRAM_API_ID", bad_id)
            monkeypatch.setenv("TELEGRAM_API_HASH", secret_hash)
            with pytest.raises(ConfigurationError) as exc_id:
                load_credentials(creds_path)
            assert secret_hash not in str(exc_id.value)
            assert secret_hash not in json.dumps(exc_id.value.to_dict())

        # Malformed short TELEGRAM_API_HASH
        monkeypatch.setenv("TELEGRAM_API_ID", "12345")
        monkeypatch.setenv("TELEGRAM_API_HASH", "bad123")
        with pytest.raises(ConfigurationError) as exc_short:
            load_credentials(creds_path)
        assert "bad123" not in str(exc_short.value)

    @pytest.mark.parametrize(
        "raw_bytes",
        [
            b"{bad json",
            b"",
            b"[]",
            b"123",
            b'{"api_id": true, "api_hash": "SECRET_HASH_123456"}',
            b'{"api_id": 0, "api_hash": "SECRET_HASH_123456"}',
            b'{"api_id": -1, "api_hash": "SECRET_HASH_123456"}',
            b'{"api_id": "abc", "api_hash": "SECRET_HASH_123456"}',
            b'{"api_id": 12345, "api_hash": ""}',
            b'{"api_id": 12345, "api_hash": "tiny"}',
            b'{"api_id": 12345, "api_hash": 123456789}',
            b'{"api_id": 12345, "api_hash": "SECRET_HASH_123456", "phone": 999}',
            b"\xff\xfe\x00\x80",  # invalid UTF-8 bytes
        ],
    )
    def test_corrupted_credentials_file_fails_cleanly_without_leaking_secret(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_bytes: bytes
    ) -> None:
        monkeypatch.delenv("TELEGRAM_API_ID", raising=False)
        monkeypatch.delenv("TELEGRAM_API_HASH", raising=False)
        creds_path = tmp_path / "credentials.json"
        creds_path.write_bytes(raw_bytes)

        with pytest.raises(ConfigurationError) as exc_info:
            load_credentials(creds_path)
        assert "SECRET_HASH_123456" not in str(exc_info.value)
        assert "SECRET_HASH_123456" not in json.dumps(exc_info.value.to_dict())

    def test_status_and_cli_never_expose_api_hash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "tg_data"
        data_dir.mkdir(parents=True)
        os.chmod(data_dir, 0o700)
        secret_hash = "ULTRA_SECRET_API_HASH_NEVER_LEAK"
        save_credentials(CredentialsConfig(api_id=55555, api_hash=secret_hash, phone="+15550001111"), data_dir / "credentials.json")

        monkeypatch.setenv("TELEGRAM_MCP_DATA_DIR", str(data_dir))
        monkeypatch.setenv("ANTIGRAVITY_PLUGINS_DIR", str(tmp_path / "plugins"))
        monkeypatch.delenv("TELEGRAM_API_ID", raising=False)
        monkeypatch.delenv("TELEGRAM_API_HASH", raising=False)

        backend = TelethonBackend(credentials_path=data_dir / "credentials.json", session_path=data_dir / "telegram")
        svc = TelegramService(
            backend=backend,
            policy_engine=PolicyEngine(PolicyConfig()),
            index_db=IndexDB(data_dir / "index.sqlite"),
            downloads_dir=data_dir / "downloads",
            policy_path=data_dir / "policy.json",
            credentials_path=data_dir / "credentials.json",
            session_file_path=data_dir / "telegram.session",
        )
        try:
            st = asyncio.run(svc.status())
            assert secret_hash not in json.dumps(st)

            assert cli.main(["status", "--json"]) == 0
            cli.main(["doctor", "--json"])
            captured = capsys.readouterr()
            assert secret_hash not in captured.out
            assert secret_hash not in captured.err
        finally:
            svc.index_db.close()


# ---------------------------------------------------------------------------
# 6. Huge 50,000-char message truncation & invalid parameters via MCP server
# ---------------------------------------------------------------------------


class TestTruncationAndInvalidInputs:
    async def test_huge_50000_char_message_truncation_via_mcp(self, make_service, fake_backend) -> None:
        huge_text = "A" * 50000
        fake_backend.messages[3001].append(
            {
                "message_id": 999,
                "chat_id": 3001,
                "chat_title": "Alice Desk",
                "topic_id": None,
                "date_utc": "2026-12-09T11:59:00Z",
                "edit_date_utc": None,
                "sender": {"id": 3001, "name": "Alice Desk", "username": "alice_desk", "is_bot": False},
                "text": huge_text,
                "text_truncated": False,
                "full_text_length": 50000,
                "links": [],
                "cashtags": [],
                "hashtags": [],
                "mentions": [],
                "reply_to": None,
                "forward": None,
                "media": None,
                "poll": None,
                "reactions": [],
                "grouped_id": None,
                "views": None,
                "forwards_count": None,
                "permalink": None,
            }
        )
        svc = make_service()
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            # Default max_chars (2000)
            is_err, res_default = await _call_mcp(session, "telegram_get_messages", {"chat": 3001, "limit": 1})
            assert not is_err
            assert res_default["ok"] is True
            msg_def = res_default["messages"][0]
            assert msg_def["message_id"] == 999
            assert msg_def["text_truncated"] is True
            assert msg_def["full_text_length"] == 50000
            assert len(msg_def["text"]) <= 2000
            assert msg_def["text"].endswith("…")

            # Custom max_chars=500
            is_err, res_500 = await _call_mcp(
                session, "telegram_get_messages", {"chat": 3001, "limit": 1, "max_chars": 500}
            )
            assert not is_err
            msg_500 = res_500["messages"][0]
            assert msg_500["text_truncated"] is True
            assert msg_500["full_text_length"] == 50000
            assert len(msg_500["text"]) <= 500

            # Full cap max_chars=50000
            is_err, res_full = await _call_mcp(
                session, "telegram_get_messages", {"chat": 3001, "limit": 1, "max_chars": 50000}
            )
            assert not is_err
            msg_full = res_full["messages"][0]
            assert msg_full["text_truncated"] is False
            assert msg_full["full_text_length"] == 50000
            assert len(msg_full["text"]) == 50000

            # Requesting max_chars > 50000 caps at 50000
            fake_backend.messages[3001].append(
                {**deepcopy(fake_backend.messages[3001][-1]), "message_id": 1000, "text": "B" * 60000, "full_text_length": 60000}
            )
            is_err, res_over = await _call_mcp(
                session, "telegram_get_messages", {"chat": 3001, "limit": 1, "max_chars": 100000}
            )
            assert not is_err
            msg_over = res_over["messages"][0]
            assert msg_over["text_truncated"] is True
            assert msg_over["full_text_length"] == 60000
            assert len(msg_over["text"]) <= 50000

    @pytest.mark.parametrize(
        ("tool_name", "args"),
        [
            ("telegram_get_messages", {"chat": 3001, "max_chars": 49}),
            ("telegram_get_messages", {"chat": 3001, "max_chars": 0}),
            ("telegram_get_messages", {"chat": 3001, "max_chars": -10}),
            ("telegram_get_messages", {"chat": 3001, "limit": 0}),
            ("telegram_get_messages", {"chat": 3001, "limit": -1}),
            ("telegram_get_messages", {"chat": 3001, "since": "not-an-iso-date"}),
            ("telegram_get_messages", {"chat": 3001, "until": "2026-13-45"}),
            ("telegram_get_message_context", {"chat": -1002001, "message_id": 0}),
            ("telegram_get_message_context", {"chat": -1002001, "message_id": -5}),
            ("telegram_get_message_context", {"chat": -1002001, "message_id": 102, "before": -1}),
            ("telegram_get_message_context", {"chat": -1002001, "message_id": 102, "after": -2}),
            ("telegram_get_message_context", {"chat": -1002001, "message_id": 102, "max_chars": 10}),
            ("telegram_get_message_thread", {"chat": -1002001, "message_id": 0}),
            ("telegram_get_message_thread", {"chat": -1002001, "message_id": -1}),
            ("telegram_get_message_thread", {"chat": -1002001, "message_id": 102, "limit": 0}),
            ("telegram_get_message_thread", {"chat": -1002001, "message_id": 102, "max_chars": 10}),
            ("telegram_get_message_by_link", {"url": "https://evil.com/macro_perps/102"}),
            ("telegram_get_message_by_link", {"url": "https://t.me/macro_perps"}),
            ("telegram_get_message_by_link", {"url": "https://t.me/macro_perps/10/102", "context_before": -1}),
            ("telegram_get_message_by_link", {"url": "https://t.me/macro_perps/10/102", "max_chars": 10}),
            ("telegram_get_pinned_messages", {"chat": -1002001, "limit": 0}),
            ("telegram_get_pinned_messages", {"chat": -1002001, "max_chars": 10}),
            ("telegram_list_chats", {"limit": 0}),
            ("telegram_list_forum_topics", {"chat": -1002001, "limit": 0}),
            ("telegram_get_unread_summary", {"max_chats": 0}),
            ("telegram_get_unread_summary", {"messages_per_chat": 0}),
            ("telegram_list_participants", {"chat": -1002001, "limit": 0}),
            ("telegram_search_messages", {"query": "   "}),
            ("telegram_search_messages", {"query": "   ", "chat": 3001}),
            ("telegram_search_messages", {"query": "$BTC", "limit": 0}),
            ("telegram_search_messages", {"query": "$BTC", "since": "bad-date"}),
            ("telegram_search_messages", {"query": "$BTC", "max_chars": 10}),
            ("telegram_sync_index", {"days": 0}),
            ("telegram_sync_index", {"days": -3}),
            ("telegram_sync_index", {"limit_per_chat": 0}),
            ("telegram_sync_index", {"max_chats": 0}),
            ("telegram_search_index", {"query": ""}),
            ("telegram_search_index", {"query": "$BTC", "limit": 0}),
            ("telegram_search_index", {"query": "$BTC", "since": "2026-99-99"}),
            ("telegram_search_index", {"query": "$BTC", "until": "not-a-date"}),
            ("telegram_download_media", {"chat": -1002001, "message_id": 0}),
            ("telegram_download_media", {"chat": -1002001, "message_id": -9}),
        ],
    )
    async def test_invalid_inputs_return_structured_error_without_crashing(
        self, make_service, tool_name: str, args: dict[str, Any]
    ) -> None:
        svc = make_service()
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            is_err, payload = await _call_mcp(session, tool_name, args)
            assert not is_err
            assert payload["ok"] is False
            assert payload["error_type"] == "invalid_input"
            assert payload["message"]

    async def test_empty_text_rejected_for_save_draft_and_send_message(self, make_service, tmp_path: Path) -> None:
        # Both TelethonBackend and TelegramService should reject empty/whitespace drafts & sends
        svc = make_service(PolicyConfig(mode=SafetyMode.READ_DRAFT_AND_SEND, deny_chats=["3002"]))
        with pytest.raises(ValueError):
            await svc.save_draft(3001, "   ")
        with pytest.raises(ValueError):
            await svc.send_message(3001, "")

        backend = TelethonBackend(
            credentials_path=tmp_path / "credentials.json",
            session_path=tmp_path / "telegram",
        )
        with pytest.raises(ValueError):
            await backend.save_draft(3001, "   ")
        with pytest.raises(ValueError):
            await backend.send_message(3001, "")


# ---------------------------------------------------------------------------
# 7. Concurrent async tool calls & multi-thread SQLite locking safety
# ---------------------------------------------------------------------------


class TestConcurrency:
    async def test_concurrent_async_service_calls_no_locking_or_races(self, make_service) -> None:
        svc = make_service()
        tasks = [
            svc.sync_index(folder="Trading", days=14),
            svc.sync_index(chat=-1002001, days=14),
            svc.sync_index(chat=3001, days=14),
            svc.get_messages(-1002001, limit=20),
            svc.get_messages(3001, limit=20),
            svc.search_index("$BTC"),
            svc.search_index("HYPE/USDC"),
            svc.search_index("", chat=3001),
            svc.status(),
            svc.index_stats(),
            svc.list_chats(folder="Trading"),
            svc.get_unread_summary(folder="Trading"),
            svc.search_messages("$BTC"),
        ]
        results = await asyncio.gather(*tasks)
        assert len(results) == len(tasks)
        assert all(r["ok"] is True for r in results)

        # Second concurrent burst after index populated
        burst = await asyncio.gather(
            *(
                [svc.search_index("$BTC") for _ in range(5)]
                + [svc.sync_index(folder="Trading", days=14) for _ in range(4)]
                + [svc.status() for _ in range(3)]
                + [svc.get_messages(-1002001) for _ in range(3)]
            )
        )
        assert all(r["ok"] is True for r in burst)
        _assert_fts_integrity(svc.index_db)

    def test_concurrent_multithread_and_multi_connection_index_db(self, tmp_path: Path) -> None:
        db_path = tmp_path / "concurrent.sqlite"
        with IndexDB(db_path) as db_primary:
            db_primary.upsert_chat(format_chat({"chat_id": 100, "title": "Concurrent", "chat_type": "group"}))

            def worker(worker_id: int) -> None:
                # Alternate between shared db_primary and a separate IndexDB connection on same file
                target_db = db_primary if worker_id % 2 == 0 else IndexDB(db_path)
                try:
                    for j in range(5):
                        msg_id = worker_id * 100 + j + 1
                        msg = format_message(
                            {
                                "id": msg_id,
                                "message": f"Concurrent $BTC packet w={worker_id} j={j}",
                                "date": datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
                                "sender": {"id": 100 + worker_id, "first_name": f"User{worker_id}"},
                            },
                            chat_id=100,
                        )
                        target_db.upsert_messages(100, [msg])
                        target_db.update_sync_state(100, high_water_msg_id=msg_id, low_water_msg_id=msg_id)
                        hits = target_db.search("$BTC", limit=10)
                        assert isinstance(hits, list)
                finally:
                    if target_db is not db_primary:
                        target_db.close()

            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(worker, i) for i in range(8)]
                for fut in futures:
                    fut.result()

            assert db_primary.stats()["total_messages"] == 40
            _assert_fts_integrity(db_primary)


# ---------------------------------------------------------------------------
# 8. Ambiguous chat title resolution & non-existent chat/message lookups
# ---------------------------------------------------------------------------


class TestResolutionAndNotFound:
    async def test_ambiguous_chat_title_returns_structured_candidates(self, make_service) -> None:
        svc = make_service()
        # "Desk" matches "Alice Desk" (3001), "Desk Alert Bot" (3003), "Archived Desk" (3004)
        with pytest.raises(EntityResolutionError) as exc_info:
            await svc.get_chat_info("Desk")
        assert len(exc_info.value.candidates) >= 2
        assert all("chat_id" in c and "title" in c for c in exc_info.value.candidates)

        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            is_err, payload = await _call_mcp(session, "telegram_get_messages", {"chat": "Desk"})
            assert not is_err
            assert payload["ok"] is False
            assert payload["error_type"] == "entity_resolution_error"
            assert len(payload["details"]["candidates"]) >= 2

    async def test_ambiguous_resolution_does_not_leak_denied_chats_in_candidates(
        self, make_service
    ) -> None:
        # 3003 ("Desk Alert Bot") and 3004 ("Archived Desk") are explicitly denied!
        # Only 3001 ("Alice Desk") is allowed. Resolving "Desk" must NOT expose 3003 or 3004 in candidates.
        svc = make_service(PolicyConfig(deny_chats=["3002", "3003", "3004"]))
        try:
            res = await svc.get_chat_info("Desk")
            assert res["chat"]["chat_id"] == 3001
        except EntityResolutionError as exc:
            leaked_ids = {c["chat_id"] for c in exc.candidates}
            assert not (leaked_ids & {3003, 3004}), f"Denied chat IDs leaked in candidates: {exc.candidates}"

    async def test_nonexistent_chat_message_and_non_forum_errors(self, make_service) -> None:
        svc = make_service()
        server = build_server(svc)
        async with create_connected_server_and_client_session(server) as session:
            for tool_name, args in (
                ("telegram_get_chat_info", {"chat": "@no_such_chat_xyz_999"}),
                ("telegram_get_messages", {"chat": 999999999}),
                ("telegram_get_message_context", {"chat": -1002001, "message_id": 999999}),
                ("telegram_get_message_thread", {"chat": -1002001, "message_id": 999999}),
                ("telegram_get_message_by_link", {"url": "https://t.me/macro_perps/999999"}),
                ("telegram_get_message_by_link", {"url": "https://t.me/nonexistent_user_xyz/10"}),
                ("telegram_download_media", {"chat": -1002001, "message_id": 999999}),
            ):
                is_err, payload = await _call_mcp(session, tool_name, args)
                assert not is_err
                assert payload["ok"] is False
                assert payload["error_type"] == "entity_resolution_error"

            is_err, not_forum = await _call_mcp(
                session, "telegram_list_forum_topics", {"chat": 3001}
            )
            assert not is_err
            assert not_forum["ok"] is False
            assert not_forum["error_type"] == "not_a_forum"


# ---------------------------------------------------------------------------
# 9. Policy matrix across EVERY read/search/index/draft/send tool
# ---------------------------------------------------------------------------


class TestFullPolicyMatrix:
    async def test_safety_mode_boundaries_read_only_draft_and_send_allowlist(
        self, make_service, fake_backend
    ) -> None:
        # Add @desk_bot dialog
        fake_backend.dialogs.append(
            {
                "chat_id": 4001,
                "title": "Desk Bot",
                "username": "desk_bot",
                "chat_type": "bot",
                "is_forum": False,
                "unread_count": 0,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": ["Trading"],
                "last_message_date_utc": "2026-12-09T11:00:00Z",
                "is_self": False,
            }
        )
        fake_backend.messages[4001] = []

        # 1) read_only blocks BOTH save_draft and send_message
        svc_ro = make_service(PolicyConfig(mode=SafetyMode.READ_ONLY, deny_chats=["3002"]))
        assert (await svc_ro.get_messages(3001))["ok"] is True
        with pytest.raises(PolicyViolationError):
            await svc_ro.save_draft(3001, "blocked draft")
        with pytest.raises(PolicyViolationError):
            await svc_ro.send_message(3001, "blocked send")
        assert fake_backend.saved_draft_calls == []
        assert fake_backend.sent_message_calls == []

        # 2) read_and_draft allows save_draft (even with allow_chats) and blocks send_message
        svc_draft = make_service(
            PolicyConfig(mode=SafetyMode.READ_AND_DRAFT, allow_chats=["3001"], deny_chats=["3002"])
        )
        draft_res = await svc_draft.save_draft(3001, "allowed draft")
        assert draft_res["ok"] is True
        with pytest.raises(PolicyViolationError):
            await svc_draft.save_draft(-1002001, "not in allow_chats")
        with pytest.raises(PolicyViolationError):
            await svc_draft.send_message(3001, "blocked send in read_and_draft")
        assert fake_backend.sent_message_calls == []

        # 3) read_draft_and_send + send_allowlist=["@desk_bot"]
        svc_send = make_service(
            PolicyConfig(
                mode=SafetyMode.READ_DRAFT_AND_SEND,
                deny_chats=["3002"],
                send_allowlist=["@desk_bot"],
            )
        )
        # @desk_bot send succeeds
        ok_send = await svc_send.send_message("@desk_bot", "ping desk bot")
        assert ok_send["ok"] is True
        # Other allowed chat (3001) blocked from send_message
        with pytest.raises(PolicyViolationError):
            await svc_send.send_message(3001, "not on send_allowlist")
        # Other allowed chat (3001) can still save_draft
        assert (await svc_send.save_draft(3001, "draft to alice"))["ok"] is True
        # Denied chat (3002) STILL blocked from save_draft AND send_message
        with pytest.raises(PolicyViolationError):
            await svc_send.save_draft(3002, "draft to denied chat")
        with pytest.raises(PolicyViolationError):
            await svc_send.send_message(3002, "send to denied chat")

    async def test_deny_chats_overrides_allow_chats_and_allow_folders_across_all_tools(
        self, make_service
    ) -> None:
        # Step 1: Seed index while -1002001 and 3001 are allowed so index-search filtering is also tested
        svc = make_service(PolicyConfig(mode=SafetyMode.READ_ONLY))
        await svc.sync_index(days=14)

        # Step 2: Apply strict policy where -1002001, 3001, and -1002003 are in BOTH allow_chats/allow_folders/send_allowlist AND deny_chats!
        strict_policy = PolicyConfig(
            mode=SafetyMode.READ_DRAFT_AND_SEND,
            allow_chats=["-1002001", "3001", "-1002002", "-1002003"],
            allow_folders=["Trading", "News"],
            deny_chats=["-1002001", "3001", "-1002003", "3002"],
            send_allowlist=["-1002001", "3001"],
        )
        assert svc.policy_path is not None
        save_policy(strict_policy, svc.policy_path)

        # Verify ALL 17 tools + list_folders + index_stats enforce deny_chats override:
        # 1. list_chats
        chats_res = await svc.list_chats()
        returned_cids = {c["chat_id"] for c in chats_res["chats"]}
        assert -1002001 not in returned_cids
        assert 3001 not in returned_cids
        assert -1002002 in returned_cids

        # 2. get_chat_info
        with pytest.raises(PolicyViolationError):
            await svc.get_chat_info(-1002001)
        with pytest.raises(PolicyViolationError):
            await svc.get_chat_info(3001)

        # 3. list_forum_topics
        with pytest.raises(PolicyViolationError):
            await svc.list_forum_topics(-1002001)

        # 4. get_unread_summary
        unread_res = await svc.get_unread_summary(folder="Trading", include_bots=True)
        unread_cids = {c["chat_id"] for c in unread_res["chats"]}
        assert -1002001 not in unread_cids
        assert 3001 not in unread_cids

        # 5. get_messages
        with pytest.raises(PolicyViolationError):
            await svc.get_messages(-1002001)
        with pytest.raises(PolicyViolationError):
            await svc.get_messages(3001)

        # 6. get_message_context
        with pytest.raises(PolicyViolationError):
            await svc.get_message_context(-1002001, 102)

        # 7. get_message_thread (direct denied chat AND denied linked discussion group -1002003)
        with pytest.raises(PolicyViolationError):
            await svc.get_message_thread(-1002001, 102)
        with pytest.raises(PolicyViolationError):
            await svc.get_message_thread(-1002002, 50)

        # 8. get_message_by_link (direct denied chat AND comment inside denied discussion group)
        with pytest.raises(PolicyViolationError):
            await svc.get_message_by_link("https://t.me/macro_perps/10/102")
        with pytest.raises(PolicyViolationError):
            await svc.get_message_by_link("https://t.me/alpha_wire/50?comment=800")

        # 9. get_pinned_messages
        with pytest.raises(PolicyViolationError):
            await svc.get_pinned_messages(-1002001)

        # 10. list_participants
        with pytest.raises(PolicyViolationError):
            await svc.list_participants(-1002001)

        # 11. search_messages (chat, folder, global)
        with pytest.raises(PolicyViolationError):
            await svc.search_messages("$BTC", chat=-1002001)
        folder_search = await svc.search_messages("$BTC", folder="Trading")
        assert all(m["chat_id"] not in {-1002001, 3001, 3002} for m in folder_search["messages"])
        global_search = await svc.search_messages("$BTC")
        assert all(m["chat_id"] not in {-1002001, 3001, 3002} for m in global_search["messages"])

        # 12. sync_index (chat & folder)
        with pytest.raises(PolicyViolationError):
            await svc.sync_index(chat=-1002001)
        folder_sync = await svc.sync_index(folder="Trading")
        assert all(c["chat_id"] not in {-1002001, 3001, 3002} for c in folder_sync["chats"])

        # 13. search_index (chat & global)
        with pytest.raises(PolicyViolationError):
            await svc.search_index("$BTC", chat=-1002001)
        idx_search = await svc.search_index("$BTC")
        assert all(h["chat_id"] not in {-1002001, 3001, 3002} for h in idx_search["hits"])
        assert idx_search["filtered_out"] >= 2

        # 14. download_media
        with pytest.raises(PolicyViolationError):
            await svc.download_media(-1002001, 101)

        # 15. list_drafts (3001 & 3002 both have drafts in FakeTelegramBackend)
        drafts_res = await svc.list_drafts()
        assert all(d["chat_id"] not in {3001, 3002} for d in drafts_res["drafts"])
        assert drafts_res["filtered_out"] >= 2

        # 16. save_draft
        with pytest.raises(PolicyViolationError):
            await svc.save_draft(-1002001, "blocked draft")
        with pytest.raises(PolicyViolationError):
            await svc.save_draft(3001, "blocked draft")

        # 17. send_message (even though in send_allowlist!)
        with pytest.raises(PolicyViolationError):
            await svc.send_message(-1002001, "blocked send")
        with pytest.raises(PolicyViolationError):
            await svc.send_message(3001, "blocked send")

        # Bonus: list_folders & index_stats reflect denied exclusion
        folders_res = await svc.list_folders()
        trading_folder = next(f for f in folders_res["folders"] if f["title"] == "Trading")
        assert trading_folder["visible_chats_count"] == 1  # only -1002002 (3003 isn't in allow_chats)
        idx_stats = await svc.index_stats()
        assert all(c["chat_id"] not in {-1002001, 3001, 3002} for c in idx_stats["chats"])

    async def test_list_drafts_fallback_enforces_username_deny_when_chat_missing_from_dialogs(
        self, make_service, fake_backend
    ) -> None:
        # Draft exists for a peer NOT returned in dialogs, denied by @username
        fake_backend.drafts.append(
            {
                "chat_id": 88888,
                "chat_title": "Hidden Denied Peer",
                "chat_username": "hidden_denied",
                "chat_type": "dm",
                "text": "Should be hidden by @hidden_denied",
                "date_utc": "2026-12-09T11:00:00Z",
                "reply_to_msg_id": None,
                "topic_id": None,
                "link_preview": True,
            }
        )
        svc = make_service(PolicyConfig(deny_chats=["@hidden_denied"]))
        drafts = await svc.list_drafts()
        assert all(d["chat_id"] != 88888 for d in drafts["drafts"]), (
            "Draft for @hidden_denied bypassed deny_chats when absent from dialogs_by_id!"
        )

    async def test_offline_search_index_enforces_deny_chats_me(
        self, make_service, fake_backend
    ) -> None:
        # Index a message in Saved Messages (chat_id=9999, is_self=True)
        svc = make_service(PolicyConfig())
        fake_backend.messages[9999] = [
            {
                "message_id": 1,
                "chat_id": 9999,
                "chat_title": "Saved Messages",
                "topic_id": None,
                "date_utc": "2026-12-09T11:00:00Z",
                "edit_date_utc": None,
                "sender": {"id": 9999, "name": "Trader One", "username": "trader_one", "is_bot": False},
                "text": "My private $BTC seed note",
                "text_truncated": False,
                "full_text_length": 25,
                "links": [],
                "cashtags": ["$BTC"],
                "hashtags": [],
                "mentions": [],
                "reply_to": None,
                "forward": None,
                "media": None,
                "poll": None,
                "reactions": [],
                "grouped_id": None,
                "views": None,
                "forwards_count": None,
                "permalink": None,
            }
        ]
        await svc.sync_index(chat="me", days=14)

        # Now deny "me" and simulate offline backend (list_dialogs raises NotAuthenticatedError)
        assert svc.policy_path is not None
        save_policy(PolicyConfig(deny_chats=["me"]), svc.policy_path)

        async def _unauth(**_kwargs: Any) -> list[dict[str, Any]]:
            raise NotAuthenticatedError("offline")

        fake_backend.list_dialogs = _unauth  # type: ignore[method-assign]
        res = await svc.search_index("$BTC")
        assert all(h["chat_id"] != 9999 for h in res["hits"]), (
            "Offline search_index leaked Saved Messages even with deny_chats=['me']!"
        )


# ---------------------------------------------------------------------------
# 10. CLI adversarial checks
# ---------------------------------------------------------------------------


class TestCLIAdversarial:
    def _setup_data_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        data_dir = tmp_path / "cli_data"
        data_dir.mkdir(parents=True)
        os.chmod(data_dir, 0o700)
        monkeypatch.setenv("TELEGRAM_MCP_DATA_DIR", str(data_dir))
        monkeypatch.setenv("ANTIGRAVITY_PLUGINS_DIR", str(tmp_path / "plugins"))
        monkeypatch.delenv("TELEGRAM_API_ID", raising=False)
        monkeypatch.delenv("TELEGRAM_API_HASH", raising=False)
        return data_dir

    def test_cli_config_mutations_validation_and_corrupted_policy_reset(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = self._setup_data_dir(tmp_path, monkeypatch)
        policy_path = data_dir / "policy.json"

        # Valid config update
        rc = cli.main(
            [
                "config",
                "--mode",
                "read_draft_and_send",
                "--allow-chat",
                "3001",
                "--deny-chat",
                "3002",
                "--allow-folder",
                "Trading",
                "--send-allow",
                "@desk_bot",
                "--include-bots",
                "false",
                "--max-media-mb",
                "10",
                "--flood-wait-sleep",
                "5",
                "--default-max-chars",
                "1500",
                "--json",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["mode"] == "read_draft_and_send"
        assert out["allow_chats"] == ["3001"]
        assert out["deny_chats"] == ["3002"]
        assert out["include_bots"] is False
        assert out["max_media_download_mb"] == 10
        assert stat.S_IMODE(policy_path.stat().st_mode) == 0o600

        # Invalid out-of-bounds options must fail cleanly without corrupting valid policy.json
        for bad_args in (
            ["config", "--max-media-mb", "0"],
            ["config", "--max-media-mb", "9999"],
            ["config", "--flood-wait-sleep", "-1"],
            ["config", "--flood-wait-sleep", "121"],
            ["config", "--default-max-chars", "50"],
            ["config", "--default-max-chars", "99999"],
        ):
            assert cli.main(bad_args) == 1
        assert load_policy(policy_path).mode == SafetyMode.READ_DRAFT_AND_SEND

        # Clear flags
        rc_clear = cli.main(
            [
                "config",
                "--clear-allow-chats",
                "--clear-deny-chats",
                "--clear-allow-folders",
                "--clear-send-allowlist",
                "--mode",
                "read_only",
                "--json",
            ]
        )
        assert rc_clear == 0
        cleared = json.loads(capsys.readouterr().out)
        assert cleared["mode"] == "read_only"
        assert cleared["allow_chats"] == []
        assert cleared["deny_chats"] == []

        # Corrupted policy.json: load_policy remediation tells user to run `telegram-ctl config`
        # Verify whether `cli.main(["config", "--mode", "read_only"])` handles or fails on corrupted policy
        policy_path.write_text("{corrupt", encoding="utf-8")
        rc_corrupt = cli.main(["config", "--show"])
        assert rc_corrupt == 1
        capsys.readouterr()

    @pytest.mark.parametrize(
        "corrupt_bytes",
        [
            b"{invalid json",
            b'{"mode": 123}',
            b'{"unknown": true}',
            b"\xff\xfe\x00\x80",  # invalid UTF-8 bytes
        ],
    )
    def test_cli_doctor_json_with_corrupted_policy(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        corrupt_bytes: bytes,
    ) -> None:
        data_dir = self._setup_data_dir(tmp_path, monkeypatch)
        policy_path = data_dir / "policy.json"
        policy_path.write_bytes(corrupt_bytes)
        os.chmod(policy_path, 0o600)

        rc = cli.main(["doctor", "--json"])
        assert rc == 1
        report = json.loads(capsys.readouterr().out)
        assert report["ok"] is False
        pol_check = next(c for c in report["checks"] if c["check"] == "policy_json")
        assert pol_check["status"] == "FAIL"

    def test_cli_doctor_json_with_corrupted_index_and_permissive_creds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = self._setup_data_dir(tmp_path, monkeypatch)
        creds_path = data_dir / "credentials.json"
        secret_hash = "DOCTOR_SECRET_HASH_999999"
        save_credentials(CredentialsConfig(api_id=12345, api_hash=secret_hash), creds_path)
        os.chmod(creds_path, 0o644)  # insecure world/group-readable permissions
        (data_dir / "index.sqlite").write_text("not a sqlite database", encoding="utf-8")

        rc = cli.main(["doctor", "--json"])
        assert rc == 1
        raw_out = capsys.readouterr().out
        assert secret_hash not in raw_out
        report = json.loads(raw_out)
        assert report["ok"] is False
        by_check = {c["check"]: c for c in report["checks"]}
        assert by_check["credentials_json"]["status"] == "FAIL"
        assert by_check["index_sqlite"]["status"] == "FAIL"

    def test_cli_search_adversarial_fts_and_policy_enforcement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = self._setup_data_dir(tmp_path, monkeypatch)
        save_policy(PolicyConfig(deny_chats=["3002"]), data_dir / "policy.json")

        with IndexDB(data_dir / "index.sqlite") as db:
            db.upsert_chat(format_chat({"chat_id": 3001, "title": "Alice Desk", "username": "alice_desk", "chat_type": "dm"}))
            db.upsert_chat(format_chat({"chat_id": 3002, "title": "Private Family Chat", "username": "private_family", "chat_type": "dm"}))
            db.upsert_messages(
                3001,
                [
                    format_message(
                        {
                            "id": 1,
                            "message": "OR NOT literal note with $BTC",
                            "date": datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
                        },
                        chat_id=3001,
                    )
                ],
            )
            db.upsert_messages(
                3002,
                [
                    format_message(
                        {
                            "id": 2,
                            "message": "Secret OR NOT family $BTC note",
                            "date": datetime(2026, 12, 9, 10, 5, tzinfo=UTC),
                        },
                        chat_id=3002,
                    )
                ],
            )

        for q in ("OR NOT *", '"unclosed', "'; DROP TABLE messages; --", "a:b", "^foo", '""'):
            rc = cli.main(["search", q, "--json"])
            assert rc == 0
            payload = json.loads(capsys.readouterr().out)
            assert all(r["chat_id"] != 3002 for r in payload["results"])

        # Searching explicitly in denied chat fails closed
        rc_denied = cli.main(["search", "$BTC", "--chat", "3002"])
        assert rc_denied == 1
        capsys.readouterr()

        # Bad --since returns 1 cleanly
        rc_bad_date = cli.main(["search", "$BTC", "--since", "bad-date"])
        assert rc_bad_date == 1
        capsys.readouterr()

        # Verify table was never dropped
        with IndexDB(data_dir / "index.sqlite") as db:
            assert db.stats()["total_messages"] == 2
            _assert_fts_integrity(db)
