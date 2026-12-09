"""Tests for local SQLite + FTS5 message search index."""

from __future__ import annotations

import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from telegram_mcp.formatting import format_chat, format_message
from telegram_mcp.index_db import IndexDB


def _make_raw_msg(
    msg_id: int,
    text: str,
    *,
    dt: datetime,
    edit_dt: datetime | None = None,
    sender_id: int = 1001,
    sender_name: str = "Alice",
    sender_username: str | None = "alice",
    fwd_from_name: str | None = None,
    media: Any = None,
    topic_id: int | None = None,
    reply_to_msg_id: int | None = None,
    reactions: list[dict] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=msg_id,
        message=text,
        date=dt,
        edit_date=edit_dt,
        sender=SimpleNamespace(
            id=sender_id,
            first_name=sender_name,
            username=sender_username,
            bot=False,
        ),
        sender_id=sender_id,
        fwd_from=SimpleNamespace(from_name=fwd_from_name, date=dt) if fwd_from_name else None,
        media=media,
        topic_id=topic_id,
        reply_to=SimpleNamespace(
            reply_to_msg_id=reply_to_msg_id,
            reply_to_top_id=topic_id,
            forum_topic=topic_id is not None,
        )
        if (reply_to_msg_id or topic_id)
        else None,
        reactions=reactions or [],
        entities=None,
    )


def _assert_fts_integrity(db: IndexDB) -> None:
    conn = db._require_conn()
    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")


def test_permissions_and_idempotent_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "secure_state" / "index.sqlite"

    with IndexDB(db_path) as db:
        dir_mode = stat.S_IMODE(db_path.parent.stat().st_mode)
        file_mode = stat.S_IMODE(db_path.stat().st_mode)
        assert dir_mode == 0o700
        assert file_mode == 0o600

        chat = format_chat(
            {
                "chat_id": -1001234567890,
                "title": "Alpha Desk",
                "username": "alpha_desk",
                "chat_type": "supergroup",
                "folders": ["Alpha"],
            }
        )
        db.upsert_chat(chat)
        msg = format_message(
            _make_raw_msg(
                1,
                "Long $BTC thesis",
                dt=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
            ),
            chat_id=-1001234567890,
            chat_title="Alpha Desk",
            chat_username="alpha_desk",
        )
        assert db.upsert_messages(-1001234567890, [msg]) == 1

        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{db_path}{suffix}")
            if target.exists():
                assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Re-open idempotently and verify stored data and permissions remain intact.
    with IndexDB(db_path) as db2:
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        hits = db2.search("$BTC")
        assert len(hits) == 1
        assert hits[0]["chat_title"] == "Alpha Desk"
        _assert_fts_integrity(db2)


def test_exact_token_and_phrase_search(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        chat_id = -1009988776655
        db.upsert_chat(
            format_chat(
                {
                    "chat_id": chat_id,
                    "title": "Crypto Flow",
                    "username": "crypto_flow",
                    "chat_type": "channel",
                    "folders": ["Trading", "Crypto"],
                    "archived": False,
                }
            )
        )

        # Ensure attribute class name contains "Filename" for format_message
        filename_attr = type(
            "DocumentAttributeFilename", (), {"file_name": "quarterly_brief_v2.pdf"}
        )()
        doc_media = SimpleNamespace(
            document=SimpleNamespace(
                mime_type="application/pdf",
                size=1024,
                attributes=[filename_attr],
            )
        )

        msgs = [
            format_message(
                _make_raw_msg(
                    10,
                    "Accumulating $BTC and swapping HYPE/USDC at 0xdeadbeef1234 with @alice #macro",
                    dt=datetime(2026, 12, 2, 12, 0, tzinfo=UTC),
                    sender_id=42,
                    sender_name="Alice",
                    sender_username="alice",
                    fwd_from_name="Macro Wire",
                    reactions=[{"emoji": "🔥", "count": 3}],
                ),
                chat_id=chat_id,
                chat_title="Crypto Flow",
                chat_username="crypto_flow",
            ),
            format_message(
                {
                    "id": 11,
                    "message": "Read the attached report https://example.org/research/note-9",
                    "date": datetime(2026, 12, 2, 13, 0, tzinfo=UTC),
                    "sender": {"id": 43, "first_name": "Bob", "username": "bob_trader"},
                    "media": doc_media,
                },
                chat_id=chat_id,
                chat_title="Crypto Flow",
                chat_username="crypto_flow",
            ),
            format_message(
                _make_raw_msg(
                    12,
                    "This exact phrase works well when matched verbatim",
                    dt=datetime(2026, 12, 2, 14, 0, tzinfo=UTC),
                    sender_id=44,
                    sender_name="Carol",
                    sender_username="carol",
                ),
                chat_id=chat_id,
                chat_title="Crypto Flow",
                chat_username="crypto_flow",
            ),
            format_message(
                _make_raw_msg(
                    13,
                    "Here phrase precedes exact so they are not adjacent",
                    dt=datetime(2026, 12, 2, 15, 0, tzinfo=UTC),
                    sender_id=44,
                    sender_name="Carol",
                    sender_username="carol",
                ),
                chat_id=chat_id,
                chat_title="Crypto Flow",
                chat_username="crypto_flow",
            ),
        ]
        assert db.upsert_messages(chat_id, msgs) == 4

        for token in ("$BTC", "$btc", "HYPE/USDC", "0xdeadbeef1234", "@alice", "#macro"):
            res = db.search(token)
            assert len(res) == 1, f"Expected 1 match for {token}"
            hit = res[0]
            assert hit["message_id"] == 10
            assert hit["chat_id"] == chat_id
            assert hit["chat_title"] == "Crypto Flow"
            assert hit["username"] == "crypto_flow"
            assert hit["chat_type"] == "channel"
            assert hit["archived"] is False
            assert hit["folders"] == ["Trading", "Crypto"]
            assert hit["cashtags"] == ["$BTC"]
            assert hit["reactions"] == [{"emoji": "🔥", "count": 3}]
            assert hit["fwd_from_name"] == "Macro Wire"
            assert hit["permalink"] == "https://t.me/crypto_flow/10"
            assert isinstance(hit["rank"], float)
            assert hit["snippet"]

        # Multi-column FTS matches: forwarded source, filename, link, sender username
        assert [r["message_id"] for r in db.search('"Macro Wire"')] == [10]
        assert [r["message_id"] for r in db.search("quarterly_brief_v2.pdf")] == [11]
        assert [r["message_id"] for r in db.search("https://example.org/research/note-9")] == [11]
        assert [r["message_id"] for r in db.search("bob_trader")] == [11]

        # Balanced exact phrase only matches adjacent words
        phrase_hits = db.search('"exact phrase"')
        assert [r["message_id"] for r in phrase_hits] == [12]
        _assert_fts_integrity(db)


def test_incremental_upsert_and_edit_keeps_fts_consistent(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        chat_id = 555
        assert db.upsert_messages(chat_id, []) == 0

        m1 = format_message(
            _make_raw_msg(
                1,
                "Initial thesis on $SOL",
                dt=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
                media={"type": "document", "filename": "draft_v1.pdf"},
            ),
            chat_id=chat_id,
        )
        m2 = format_message(
            _make_raw_msg(
                2,
                "Second post about $ETH",
                dt=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
            ),
            chat_id=chat_id,
        )
        assert db.upsert_messages(chat_id, [m1, m2]) == 2
        assert [r["message_id"] for r in db.search("$SOL")] == [1]
        assert [r["message_id"] for r in db.search("draft_v1.pdf")] == [1]

        # Edit message 1: change text, remove media, set edit_date_utc
        m1_edited = format_message(
            _make_raw_msg(
                1,
                "Revised thesis on $AVAX",
                dt=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
                edit_dt=datetime(2026, 12, 1, 9, 30, tzinfo=UTC),
                media=None,
            ),
            chat_id=chat_id,
        )
        assert db.upsert_messages(chat_id, [m1_edited]) == 1

        assert db.search("$SOL") == []
        assert db.search("draft_v1.pdf") == []
        avax_hits = db.search("$AVAX")
        assert len(avax_hits) == 1
        assert avax_hits[0]["edit_date_utc"] == "2026-12-01T09:30:00Z"
        assert avax_hits[0]["media_type"] is None
        assert db.stats()["total_messages"] == 2
        _assert_fts_integrity(db)


def test_search_filters_and_empty_query_modes(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        db.upsert_chat(
            format_chat(
                {
                    "chat_id": 100,
                    "title": "Alpha",
                    "chat_type": "supergroup",
                    "folders": ["Alpha"],
                }
            )
        )
        db.upsert_chat(
            format_chat(
                {
                    "chat_id": 200,
                    "title": "Alpha Research",
                    "chat_type": "supergroup",
                    "folders": ["Alpha Research"],
                }
            )
        )

        msgs_100 = [
            format_message(
                _make_raw_msg(
                    1,
                    "Market note one https://news.example/1",
                    dt=datetime(2026, 12, 1, 8, 0, tzinfo=UTC),
                    sender_id=10,
                    sender_name="Alice",
                    sender_username="alice",
                    media={"type": "photo", "filename": "chart1.jpg"},
                ),
                chat_id=100,
            ),
            format_message(
                _make_raw_msg(
                    2,
                    "Market note two without attachments",
                    dt=datetime(2026, 12, 3, 12, 0, tzinfo=UTC),
                    sender_id=20,
                    sender_name="Alice Two",
                    sender_username="alice2",
                ),
                chat_id=100,
            ),
        ]
        msgs_200 = [
            format_message(
                _make_raw_msg(
                    3,
                    "Market note three from research folder",
                    dt=datetime(2026, 12, 5, 18, 0, tzinfo=UTC),
                    sender_id=10,
                    sender_name="Alice",
                    sender_username="alice",
                    media={"type": "document", "filename": "model.xlsx"},
                ),
                chat_id=200,
            ),
        ]
        db.upsert_messages(100, msgs_100)
        db.upsert_messages(200, msgs_200)

        # Empty chat_ids always yields []
        assert db.search("Market", chat_ids=[]) == []
        assert db.search("", chat_ids=[]) == []

        # No query and no filters yields []
        assert db.search("") == []
        assert db.search("   ") == []

        # Limit <= 0 yields []
        assert db.search("Market", limit=0) == []

        # Folder match is case-insensitive and exact (no substring match against "Alpha Research")
        folder_hits = db.search("Market", folder="alpha")
        assert {r["message_id"] for r in folder_hits} == {1, 2}

        # from_user matches @handle, bare handle, display name, or numeric sender_id without false prefix match
        assert {r["message_id"] for r in db.search("Market", from_user="@ALICE")} == {1, 3}
        assert {r["message_id"] for r in db.search("Market", from_user="alice")} == {1, 3}
        assert [r["message_id"] for r in db.search("Market", from_user="Alice Two")] == [2]
        assert {r["message_id"] for r in db.search("Market", from_user="10")} == {1, 3}
        assert db.search("Market", from_user="@") == []

        # chat_ids filter
        assert {r["message_id"] for r in db.search("Market", chat_ids=[100])} == {1, 2}

        # since / until including date-only until
        assert [
            r["message_id"]
            for r in db.search("Market", since="2026-12-02T00:00:00Z", until="2026-12-04T00:00:00Z")
        ] == [2]
        assert [r["message_id"] for r in db.search("Market", since="2026-12-05", until="2026-12-05")] == [3]

        # has_media / has_links
        assert {r["message_id"] for r in db.search("Market", has_media=True)} == {1, 3}
        assert [r["message_id"] for r in db.search("Market", has_media=False)] == [2]
        assert [r["message_id"] for r in db.search("Market", has_links=True)] == [1]
        assert {r["message_id"] for r in db.search("Market", has_links=False)} == {2, 3}

        # Empty query WITH filters runs date_utc DESC filter-only query
        filter_only = db.search("", chat_ids=[100, 200], limit=2)
        assert [r["message_id"] for r in filter_only] == [3, 2]
        assert all(r["rank"] is None for r in filter_only)


def test_sync_state_prune_stats_and_vacuum(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        assert db.get_sync_state(100) is None

        db.upsert_chat(format_chat({"chat_id": 100, "title": "Chat One", "chat_type": "dm"}))
        db.upsert_chat(format_chat({"chat_id": 200, "title": "Chat Two", "chat_type": "dm"}))

        db.upsert_messages(
            100,
            [
                format_message(
                    _make_raw_msg(50, "old msg", dt=datetime(2026, 12, 1, 10, 0, tzinfo=UTC)),
                    chat_id=100,
                ),
                format_message(
                    _make_raw_msg(60, "mid msg", dt=datetime(2026, 12, 2, 10, 0, tzinfo=UTC)),
                    chat_id=100,
                ),
            ],
        )
        s1 = db.update_sync_state(100, high_water_msg_id=60, low_water_msg_id=50, added_count=2)
        assert s1["high_water_msg_id"] == 60
        assert s1["low_water_msg_id"] == 50
        assert s1["total_synced"] == 2

        # Forward incremental sync + older backfill + empty sync keep monotonic bounds
        db.upsert_messages(
            100,
            [
                format_message(
                    _make_raw_msg(75, "new msg", dt=datetime(2026, 12, 4, 10, 0, tzinfo=UTC)),
                    chat_id=100,
                ),
                format_message(
                    _make_raw_msg(10, "backfill msg", dt=datetime(2026, 11, 25, 10, 0, tzinfo=UTC)),
                    chat_id=100,
                ),
            ],
        )
        s2 = db.update_sync_state(100, high_water_msg_id=75, low_water_msg_id=None, added_count=1)
        assert s2["high_water_msg_id"] == 75
        assert s2["low_water_msg_id"] == 50
        assert s2["total_synced"] == 4

        s3 = db.update_sync_state(100, high_water_msg_id=None, low_water_msg_id=10, added_count=999)
        assert s3["high_water_msg_id"] == 75
        assert s3["low_water_msg_id"] == 10
        assert s3["total_synced"] == 4  # derived from COUNT(*), ignoring inaccurate added_count

        db.upsert_messages(
            200,
            [
                format_message(
                    _make_raw_msg(5, "keep this chat", dt=datetime(2026, 12, 6, 10, 0, tzinfo=UTC)),
                    chat_id=200,
                ),
            ],
        )
        db.update_sync_state(200, high_water_msg_id=5, low_water_msg_id=5, added_count=1)

        st = db.stats()
        assert st["db_path"] == str(db_path)
        assert st["db_size_bytes"] > 0
        assert st["total_chats"] == 2
        assert st["total_messages"] == 5
        assert st["oldest_date_utc"] == "2026-11-25T10:00:00Z"
        assert st["newest_date_utc"] == "2026-12-06T10:00:00Z"
        assert [c["chat_id"] for c in st["chats"]] == [200, 100]

        # Prune chat 100 and verify FTS + sync_state cleanup
        deleted = db.prune_chat(100)
        assert deleted == 4
        assert db.get_sync_state(100) is None
        assert db.search("backfill") == []
        assert [r["chat_id"] for r in db.search("keep")] == [200]
        _assert_fts_integrity(db)

        db.vacuum()
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        _assert_fts_integrity(db)


@pytest.mark.parametrize(
    "adversarial_query",
    [
        "",
        "   ",
        '"unclosed',
        '"unclosed quote with $BTC',
        'OR NOT * NEAR()',
        "AND OR NOT",
        '"""',
        '""',
        '""""""',
        "'; DROP TABLE messages; --",
        "***",
        "...",
        "((()))",
        "nonexistent_col:secret",
        "^prefix* {a b} : c",
        "NEAR(foo bar, 3)",
        "null\x00byte",
        "\x00",
    ],
)
def test_adversarial_fts_queries_never_crash(tmp_path: Path, adversarial_query: str) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        db.upsert_messages(
            1,
            [
                format_message(
                    _make_raw_msg(
                        1,
                        "Normal message with $BTC and OR NOT words",
                        dt=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
                    ),
                    chat_id=1,
                )
            ],
        )
        sanitized = IndexDB.sanitize_fts_query(adversarial_query)
        assert isinstance(sanitized, str)
        results = db.search(adversarial_query)
        assert isinstance(results, list)
        # Ensure table was not dropped and unclosed quotes still safely match valid tokens
        assert len(db.search("$BTC")) == 1


def test_fts_literal_operators_unclosed_quotes_and_null_updates(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    with IndexDB(db_path) as db:
        db.upsert_messages(
            1,
            [
                format_message(
                    {
                        "id": 1,
                        "message": "Decision is OR NOT binary with $BTC",
                        "date": datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
                    },
                    chat_id=1,
                )
            ],
        )
        assert [r["message_id"] for r in db.search("OR NOT")] == [1]
        assert [r["message_id"] for r in db.search('"$BTC')] == [1]
        assert db.search('"""', chat_ids=[1]) == []

        # Transition NULL -> non-NULL -> NULL on indexed nullable columns
        db.upsert_messages(
            1,
            [
                format_message(
                    SimpleNamespace(
                        id=1,
                        message="Decision is OR NOT binary with $BTC",
                        date=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
                        sender=SimpleNamespace(id=9, first_name="Dana", username="dana", bot=False),
                        fwd_from=SimpleNamespace(from_name="Desk Wire", date=None),
                    ),
                    chat_id=1,
                )
            ],
        )
        assert [r["message_id"] for r in db.search("Dana")] == [1]
        assert [r["message_id"] for r in db.search('"Desk Wire"')] == [1]
        _assert_fts_integrity(db)

        db.upsert_messages(
            1,
            [
                format_message(
                    SimpleNamespace(
                        id=1,
                        message="Decision is OR NOT binary with $BTC",
                        date=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
                        sender=None,
                        fwd_from=None,
                    ),
                    chat_id=1,
                )
            ],
        )
        assert db.search("Dana") == []
        assert db.search('"Desk Wire"') == []
        _assert_fts_integrity(db)
