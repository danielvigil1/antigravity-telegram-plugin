"""Real MCP stdio protocol tests against scripts/run-mcp.sh and FastMCP."""

from __future__ import annotations

import json
import os
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.memory import create_connected_server_and_client_session

from telegram_mcp.server import build_server

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
RUN_MCP_SH = PLUGIN_ROOT / "scripts" / "run-mcp.sh"

EXPECTED_TOOLS = {
    "telegram_status",
    "telegram_list_folders",
    "telegram_list_chats",
    "telegram_get_chat_info",
    "telegram_list_forum_topics",
    "telegram_get_unread_summary",
    "telegram_get_messages",
    "telegram_get_message_context",
    "telegram_get_message_thread",
    "telegram_get_message_by_link",
    "telegram_get_pinned_messages",
    "telegram_list_participants",
    "telegram_search_messages",
    "telegram_sync_index",
    "telegram_search_index",
    "telegram_index_stats",
    "telegram_download_media",
    "telegram_list_drafts",
    "telegram_save_draft",
    "telegram_send_message",
}


async def test_in_memory_mcp_session_lists_all_20_tools_and_annotations(make_service) -> None:
    svc = make_service()
    server = build_server(svc)

    async with create_connected_server_and_client_session(server) as session:
        tools_result = await session.list_tools()
        tools_by_name = {t.name: t for t in tools_result.tools}
        assert set(tools_by_name.keys()) == EXPECTED_TOOLS
        assert len(tools_by_name) == 20

        assert tools_by_name["telegram_status"].annotations.readOnlyHint is True
        assert tools_by_name["telegram_get_messages"].annotations.readOnlyHint is True
        assert tools_by_name["telegram_send_message"].annotations.destructiveHint is True
        assert tools_by_name["telegram_save_draft"].annotations.destructiveHint is False
        assert "topic_id" in tools_by_name["telegram_search_messages"].inputSchema["properties"]
        assert "clear" in tools_by_name["telegram_save_draft"].inputSchema["properties"]

        call_res = await session.call_tool("telegram_get_unread_summary", {"folder": "Trading"})
        payload = json.loads(call_res.content[0].text)
        assert payload["ok"] is True
        assert payload["returned_chats"] >= 2


async def test_stdio_run_mcp_script_clean_jsonrpc_and_unauthenticated_status(tmp_path: Path) -> None:
    data_dir = tmp_path / "empty_tg_data"
    env = os.environ.copy()
    env["TELEGRAM_MCP_DATA_DIR"] = str(data_dir)
    env["PLUGIN_ROOT"] = str(PLUGIN_ROOT)
    env.pop("TELEGRAM_API_ID", None)
    env.pop("TELEGRAM_API_HASH", None)

    params = StdioServerParameters(
        command="/bin/sh",
        args=[str(RUN_MCP_SH)],
        env=env,
    )
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
            init_res = await session.initialize()
            assert init_res.serverInfo.name == "telegram"

            tools_res = await session.list_tools()
            assert {t.name for t in tools_res.tools} == EXPECTED_TOOLS

            status_res = await session.call_tool("telegram_status", {})
            assert not status_res.isError
            status_payload = json.loads(status_res.content[0].text)
            assert status_payload["ok"] is True
            assert status_payload["authenticated"] is False
            assert any("telegram-ctl login" in step for step in status_payload["next_steps"])
