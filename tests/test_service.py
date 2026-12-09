"""End-to-end service layer tests covering all 20 operations and policy boundaries."""

from __future__ import annotations

from pathlib import Path

import pytest

from telegram_mcp.config import PolicyConfig, PolicyViolationError, SafetyMode, save_policy


async def test_status_and_folder_triage(make_service) -> None:
    svc = make_service()
    st = await svc.status()
    assert st["ok"] is True
    assert st["authenticated"] is True
    assert st["policy"]["mode"] == "read_and_draft"

    folders = await svc.list_folders()
    assert folders["ok"] is True
    names = {f["title"]: f["visible_chats_count"] for f in folders["folders"]}
    assert names["Trading"] == 4  # -1002001, -1002002, 3001, 3003 (3004 archived!)
    assert names["Personal"] == 0  # 3002 is in deny_chats

    chats = await svc.list_chats(folder="Trading")
    cids = {c["chat_id"] for c in chats["chats"]}
    assert {-1002001, -1002002, 3001, 3003} == cids
    assert 3002 not in cids
    assert 3004 not in cids


async def test_unread_summary_excludes_bots_by_default_and_denied_chats(make_service) -> None:
    svc = make_service()
    digest = await svc.get_unread_summary(folder="Trading")
    assert digest["ok"] is True
    cids = {c["chat_id"] for c in digest["chats"]}
    assert 3003 not in cids  # bot excluded by default
    assert 3002 not in cids  # denied
    assert -1002001 in cids
    assert 3001 in cids


async def test_messages_reply_previews_context_topics_and_pins(make_service) -> None:
    svc = make_service()

    topics = await svc.list_forum_topics("Macro & Perps Forum")
    assert topics["ok"] is True
    assert [t["title"] for t in topics["topics"]] == ["Perps", "Macro"]

    msgs = await svc.get_messages(-1002001, topic_id=10, include_reply_previews=True)
    assert msgs["ok"] is True
    by_id = {m["message_id"]: m for m in msgs["messages"]}
    assert by_id[102]["reply_to"]["preview"]["message_id"] == 101
    assert "HYPE/USDC" in by_id[102]["reply_to"]["preview"]["text"]

    ctx = await svc.get_message_context(-1002001, message_id=102, before=1, after=1)
    assert [m["message_id"] for m in ctx["messages"]] == [101, 102, 103]

    pins = await svc.get_pinned_messages(-1002001)
    assert [m["message_id"] for m in pins["messages"]] == [101]


async def test_thread_checks_linked_discussion_group_policy(make_service) -> None:
    # allow_folders=["Trading"] means -1002003 (not in Trading folder) is denied!
    svc = make_service(PolicyConfig(allow_folders=["Trading"], deny_chats=["3002"]))
    with pytest.raises(PolicyViolationError):
        await svc.get_message_thread(-1002002, 50)

    # When unrestricted folders, linked comment thread succeeds
    svc_open = make_service(PolicyConfig(deny_chats=["3002"]))
    thread = await svc_open.get_message_thread(-1002002, 50)
    assert thread["ok"] is True
    assert thread["thread_chat_id"] == -1002003
    assert thread["messages"][0]["message_id"] == 800


async def test_get_message_by_link_and_participants(make_service) -> None:
    svc = make_service()
    res = await svc.get_message_by_link("https://t.me/macro_perps/10/102", context_before=1, context_after=1)
    assert res["ok"] is True
    assert res["message"]["message_id"] == 102
    assert [m["message_id"] for m in res["context"]] == [101, 102, 103]

    parts = await svc.list_participants(-1002001, query="bob")
    assert len(parts["participants"]) == 1
    assert parts["participants"][0]["username"] == "bob_quant"


async def test_global_search_sync_and_live_policy_reload(make_service, tmp_path: Path) -> None:
    svc = make_service()
    live_hits = await svc.search_messages("$BTC")
    hit_cids = {m["chat_id"] for m in live_hits["messages"]}
    assert 3002 not in hit_cids
    assert -1002001 in hit_cids

    sync_res = await svc.sync_index(folder="Trading", days=14)
    assert sync_res["ok"] is True
    assert sync_res["messages_indexed"] >= 5

    # Incremental second sync fetches only new messages (> high_water) -> 0 added
    sync_res_2 = await svc.sync_index(folder="Trading", days=14)
    assert sync_res_2["messages_indexed"] == 0

    idx_hits = await svc.search_index("$BTC")
    assert idx_hits["returned"] >= 2
    assert all(h["chat_id"] != 3002 for h in idx_hits["hits"])

    # Now deny -1002001 on disk — live policy reload blocks search_index immediately!
    new_policy = PolicyConfig(mode=SafetyMode.READ_ONLY, deny_chats=["3002", "-1002001"])
    save_policy(new_policy, svc.policy_path)
    idx_after = await svc.search_index("$BTC")
    assert all(h["chat_id"] != -1002001 for h in idx_after["hits"])
    assert idx_after["filtered_out"] >= 1


async def test_download_media_and_draft_vs_send_modes(make_service) -> None:
    svc = make_service()
    dl = await svc.download_media(-1002001, 101)
    assert dl["ok"] is True
    assert Path(dl["path"]).exists()

    # Oversized media (80 MB > default 25 MB) blocked
    with pytest.raises(PolicyViolationError):
        await svc.download_media(-1002002, 50)

    # Drafts filtered by policy
    drafts = await svc.list_drafts()
    assert [d["chat_id"] for d in drafts["drafts"]] == [3001]

    # Save draft allowed in read_and_draft
    saved = await svc.save_draft(3001, "Follow-up on $BTC", reply_to_msg_id=10)
    assert saved["ok"] is True

    # Send blocked in read_and_draft
    with pytest.raises(PolicyViolationError):
        await svc.send_message(3001, "Should fail")

    # Enable read_draft_and_send with send_allowlist=["me"]
    save_policy(
        PolicyConfig(mode=SafetyMode.READ_DRAFT_AND_SEND, deny_chats=["3002"], send_allowlist=["me"]),
        svc.policy_path,
    )
    with pytest.raises(PolicyViolationError):
        await svc.send_message(3001, "Not on send allowlist")

    sent_me = await svc.send_message("me", "Note to self")
    assert sent_me["ok"] is True
    assert sent_me["message"]["chat_id"] == 9999


def test_cli_config_reset_and_doctor_readonly_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import json
    import os
    import stat

    from telegram_mcp import cli
    from telegram_mcp.config import load_policy
    from telegram_mcp.formatting import format_chat
    from telegram_mcp.index_db import IndexDB

    data_dir = tmp_path / "cli_ro"
    data_dir.mkdir()
    os.chmod(data_dir, 0o700)
    monkeypatch.setenv("TELEGRAM_MCP_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ANTIGRAVITY_PLUGINS_DIR", str(tmp_path / "plugins"))

    # Corrupted policy.json can be repaired via --reset
    policy_path = data_dir / "policy.json"
    policy_path.write_text("{corrupt", encoding="utf-8")
    os.chmod(policy_path, 0o600)
    assert cli.main(["config", "--reset", "--mode", "read_only", "--json"]) == 0
    capsys.readouterr()
    assert load_policy(policy_path).mode == SafetyMode.READ_ONLY

    # doctor must NOT mutate index.sqlite permissions when auditing 0644 perms
    db_path = data_dir / "index.sqlite"
    with IndexDB(db_path) as db:
        db.upsert_chat(format_chat({"chat_id": 3001, "title": "Desk", "chat_type": "dm"}))
    os.chmod(db_path, 0o644)

    rc = cli.main(["doctor", "--json"])
    assert rc == 1
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o644
    report = json.loads(capsys.readouterr().out)
    by_check = {c["check"]: c for c in report["checks"]}
    assert by_check["index_sqlite_perms"]["status"] == "FAIL"
    assert by_check["index_sqlite"]["status"] == "PASS"


async def test_search_messages_topic_id_validation_and_scoping(make_service) -> None:
    svc = make_service()
    res = await svc.search_messages("basis", chat=-1002001, topic_id=10)
    assert res["ok"] is True
    assert res["scope"] == "chat"
    assert res["topic_id"] == 10
    assert [m["message_id"] for m in res["messages"]] == [102]

    # Topic 20 has "CPI" only; searching "basis" in topic 20 yields empty
    empty = await svc.search_messages("basis", chat=-1002001, topic_id=20)
    assert empty["returned"] == 0

    with pytest.raises(ValueError, match="topic_id requires a specific chat"):
        await svc.search_messages("basis", topic_id=10)
    with pytest.raises(ValueError, match="topic_id must be a positive integer"):
        await svc.search_messages("basis", chat=-1002001, topic_id=0)
    with pytest.raises(ValueError, match="topic_id must be a positive integer"):
        await svc.search_messages("basis", chat=-1002001, topic_id=True)  # type: ignore[arg-type]


async def test_save_draft_clear_and_send_allowlist_topic_options(make_service) -> None:
    svc = make_service()
    # read_and_draft can clear an existing draft
    before = await svc.list_drafts()
    assert [d["chat_id"] for d in before["drafts"]] == [3001]

    cleared = await svc.save_draft(3001, clear=True)
    assert cleared["ok"] is True
    assert cleared["cleared"] is True
    assert cleared["draft"] is None
    after = await svc.list_drafts()
    assert after["returned"] == 0

    # Empty non-clear draft still rejected
    with pytest.raises(ValueError, match="Draft text cannot be empty"):
        await svc.save_draft(3001, "   ", clear=False)

    # read_only blocks clearing drafts; denied chat blocks clearing drafts
    save_policy(
        PolicyConfig(mode=SafetyMode.READ_ONLY, deny_chats=["3002"]),
        svc.policy_path,
    )
    with pytest.raises(PolicyViolationError):
        await svc.save_draft(3001, clear=True)

    save_policy(
        PolicyConfig(mode=SafetyMode.READ_AND_DRAFT, deny_chats=["3002"]),
        svc.policy_path,
    )
    with pytest.raises(PolicyViolationError):
        await svc.save_draft(3002, clear=True)

    # archived chat (3004) fails closed for save_draft and send_message when include_archived=False
    save_policy(
        PolicyConfig(
            mode=SafetyMode.READ_DRAFT_AND_SEND,
            deny_chats=["3002"],
            send_allowlist=["-1002001", "3004"],
            include_archived=False,
        ),
        svc.policy_path,
    )
    with pytest.raises(PolicyViolationError):
        await svc.save_draft(3004, "Blocked archived draft")
    with pytest.raises(PolicyViolationError):
        await svc.send_message(3004, "Blocked archived send")

    # read_draft_and_send with send_allowlist enforces recipient & passes topic/reply/link_preview
    save_policy(
        PolicyConfig(
            mode=SafetyMode.READ_DRAFT_AND_SEND,
            deny_chats=["3002"],
            send_allowlist=["-1002001"],
        ),
        svc.policy_path,
    )
    with pytest.raises(PolicyViolationError):
        await svc.send_message(3001, "Not allowlisted")

    sent = await svc.send_message(
        -1002001,
        "Confirmed allowlist test",
        reply_to_msg_id=102,
        topic_id=10,
        link_preview=False,
    )
    assert sent["ok"] is True
    assert sent["message"]["chat_id"] == -1002001
    assert sent["message"]["topic_id"] == 10
    assert sent["message"]["reply_to"]["message_id"] == 102
    assert sent["message"]["permalink"] == "https://t.me/macro_perps/10/203"


async def test_telethon_backend_rich_message_search_thread_and_forum_draft(tmp_path: Path) -> None:
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from telethon.tl import functions, types

    from telegram_mcp.client import TelethonBackend, _build_reply_to

    # _build_reply_to for forum drafts uses reply_to_msg_id=0 + top_msg_id=tid
    draft_hdr = _build_reply_to(None, 10, for_draft=True)
    assert isinstance(draft_hdr, types.InputReplyToMessage)
    assert draft_hdr.reply_to_msg_id == 0
    assert draft_hdr.top_msg_id == 10

    send_hdr = _build_reply_to(None, 10, for_draft=False)
    assert isinstance(send_hdr, types.InputReplyToMessage)
    assert send_hdr.reply_to_msg_id == 10
    assert send_hdr.top_msg_id == 10

    # Mock Telethon client for get_messages (topic+search inside RichMessage), get_message_thread, and save_draft(clear=True)
    rich_body = types.RichMessage(
        blocks=[
            types.PageBlockParagraph(text=types.TextPlain(text="Sample precedent hold"))
        ],
        photos=[],
        documents=[],
    )
    msg_topic = types.Message(
        id=5001,
        peer_id=types.PeerChannel(channel_id=1234567890),
        date=datetime(2026, 12, 9, 10, 41, tzinfo=UTC),
        message="",
        from_id=types.PeerUser(user_id=701),
        reply_to=types.MessageReplyHeader(reply_to_msg_id=5000, reply_to_top_id=20, forum_topic=True),
        rich_message=rich_body,
        action=types.MessageActionTopicEdit(title="Topic"),
    )
    root_msg = types.Message(
        id=5000,
        peer_id=types.PeerChannel(channel_id=1234567890),
        date=datetime(2026, 12, 9, 10, 2, tzinfo=UTC),
        message="Precedent prompt",
        from_id=types.PeerUser(user_id=702),
        reply_to=types.MessageReplyHeader(reply_to_msg_id=20, reply_to_top_id=20, forum_topic=True),
    )

    entity = types.Channel(
        id=1234567890,
        title="Desk Forum",
        photo=types.ChatPhotoEmpty(),
        date=datetime(2026, 1, 1, tzinfo=UTC),
        access_hash=12345,
        megagroup=True,
        forum=True,
    )

    class StubClient:
        def __init__(self) -> None:
            self.requests: list[object] = []

        def is_connected(self) -> bool:
            return True

        async def is_user_authorized(self) -> bool:
            return True

        async def get_me(self) -> SimpleNamespace:
            return SimpleNamespace(id=555, first_name="Tester", last_name=None, username="tester", bot=False)

        async def get_messages(self, ent, ids=None):
            if ids == [5000]:
                return [root_msg]
            return []

        async def iter_messages(self, ent, **kwargs):
            items = [root_msg, msg_topic]
            for item in items:
                yield item

        async def __call__(self, req):
            self.requests.append(req)
            return True

    backend = TelethonBackend(
        credentials_path=tmp_path / "creds.json",
        session_path=tmp_path / "test.session",
    )
    stub = StubClient()
    backend._client = stub
    backend._me = await stub.get_me()
    backend._me_id = 555
    chat_id = -1001234567890
    backend._entities_by_id[chat_id] = entity
    backend._dialogs_by_id[chat_id] = {
        "chat_id": chat_id,
        "title": "Desk Forum",
        "username": None,
        "chat_type": "forum",
        "is_forum": True,
    }

    # Topic search finds RichMessage text even when msg.message == ""
    found = await backend.get_messages(chat_id, topic_id=20, search="Sample precedent")
    assert [m["message_id"] for m in found] == [5001]
    assert "Sample precedent hold" in found[0]["text"]

    # Thread native replies keep action+rich_message message instead of skipping it
    thread = await backend.get_message_thread(chat_id, 5000, limit=10)
    assert [m["message_id"] for m in thread["messages"]] == [5000, 5001]

    # save_draft with clear=True sends empty SaveDraftRequest with reply_to_msg_id=0 and top_msg_id=20
    clear_res = await backend.save_draft(chat_id, topic_id=20, clear=True)
    assert clear_res["cleared"] is True
    last_req = stub.requests[-1]
    assert isinstance(last_req, functions.messages.SaveDraftRequest)
    assert last_req.message == ""
    assert last_req.reply_to.reply_to_msg_id == 0
    assert last_req.reply_to.top_msg_id == 20
