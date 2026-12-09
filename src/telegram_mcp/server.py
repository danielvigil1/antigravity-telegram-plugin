"""FastMCP stdio server exposing policy-enforced Telegram MTProto tools."""

from __future__ import annotations

import logging
import sys
from collections.abc import AsyncIterator, Awaitable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .client import TelethonBackend
from .config import (
    ConfigurationError,
    PolicyConfig,
    SafetyMode,
    TelegramMCPError,
    load_policy,
)
from .index_db import IndexDB
from .paths import (
    ensure_secure_dir,
    get_credentials_path,
    get_data_dir,
    get_downloads_dir,
    get_index_db_path,
    get_policy_path,
    get_session_file_path,
    get_session_path,
)
from .policy import PolicyEngine
from .service import TelegramService

logger = logging.getLogger("telegram_mcp.server")

_READ_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
)
_LOCAL_WRITE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
)
_DRAFT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
)
_SEND_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
)


def _configure_stderr_logging() -> None:
    """Route all Python logging strictly to stderr so stdout remains clean JSON-RPC."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
        force=True,
    )
    for handler in logging.getLogger().handlers:
        if isinstance(handler, logging.StreamHandler):
            handler.setStream(sys.stderr)


def _create_default_service() -> TelegramService:
    data_dir = ensure_secure_dir(get_data_dir())
    policy_path = get_policy_path(data_dir)
    credentials_path = get_credentials_path(data_dir)
    session_path = get_session_path(data_dir)
    session_file_path = get_session_file_path(data_dir)
    downloads_dir = ensure_secure_dir(get_downloads_dir(data_dir))
    index_db_path = get_index_db_path(data_dir)

    try:
        initial_policy = load_policy(policy_path)
    except ConfigurationError as exc:
        logger.warning("Failed to load policy at startup (%s); failing closed until repaired.", exc)
        initial_policy = PolicyConfig(mode=SafetyMode.READ_ONLY)

    backend = TelethonBackend(
        credentials_path=credentials_path,
        session_path=session_path,
        policy=initial_policy,
        policy_path=policy_path,
    )
    index_db = IndexDB(index_db_path)
    return TelegramService(
        backend=backend,
        policy_engine=PolicyEngine(initial_policy),
        index_db=index_db,
        downloads_dir=downloads_dir,
        policy_path=policy_path,
        credentials_path=credentials_path,
        session_file_path=session_file_path,
    )


async def _run_tool(tool_name: str, coro: Awaitable[dict[str, Any]]) -> dict[str, Any]:
    try:
        return await coro
    except TelegramMCPError as exc:
        return exc.to_dict()
    except ValueError as exc:
        return {
            "ok": False,
            "error_type": "invalid_input",
            "message": str(exc),
        }
    except Exception as exc:
        logger.exception("Unhandled error in MCP tool %s", tool_name)
        return {
            "ok": False,
            "error_type": "internal_error",
            "message": f"{type(exc).__name__}: {exc}",
        }


def build_server(service: TelegramService | None = None) -> FastMCP:
    """Create and register all 20 Telegram MCP tools on a FastMCP instance."""
    _configure_stderr_logging()
    owns_service = service is None
    active_service = service if service is not None else _create_default_service()

    @asynccontextmanager
    async def _lifespan(_app: FastMCP) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_service:
                try:
                    await active_service.backend.close()
                except Exception:
                    logger.exception("Error closing Telegram backend")
                try:
                    active_service.index_db.close()
                except Exception:
                    logger.exception("Error closing IndexDB")

    mcp = FastMCP(
        name="telegram",
        instructions=(
            "Read-first, policy-enforced Telegram MTProto MCP server. "
            "Reading never marks messages read. Check `telegram_status` first if unauthenticated."
        ),
        lifespan=_lifespan,
    )

    @mcp.tool(
        name="telegram_status",
        description="Check Telegram configuration, authentication status, active safety policy summary, and local FTS5 index stats.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_status() -> dict[str, Any]:
        return await _run_tool("telegram_status", active_service.status())

    @mcp.tool(
        name="telegram_list_folders",
        description="List Telegram dialog folders with visible chat counts allowed by policy.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_list_folders() -> dict[str, Any]:
        return await _run_tool("telegram_list_folders", active_service.list_folders())

    @mcp.tool(
        name="telegram_list_chats",
        description="List policy-allowed Telegram chats with optional folder, chat_type, unread_only, archive, and search query filters.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_list_chats(
        folder: str | None = None,
        chat_type: str | None = None,
        unread_only: bool = False,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_list_chats",
            active_service.list_chats(
                folder=folder,
                chat_type=chat_type,
                unread_only=unread_only,
                include_archived=include_archived,
                query=query,
                limit=limit,
            ),
        )

    @mcp.tool(
        name="telegram_get_chat_info",
        description="Resolve a chat by ID, @username, title, or t.me link and return metadata plus effective policy access.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_chat_info(chat: str | int) -> dict[str, Any]:
        return await _run_tool("telegram_get_chat_info", active_service.get_chat_info(chat))

    @mcp.tool(
        name="telegram_list_forum_topics",
        description="List topics inside a Telegram forum supergroup.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_list_forum_topics(
        chat: str | int,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_list_forum_topics",
            active_service.list_forum_topics(chat, query=query, limit=limit),
        )

    @mcp.tool(
        name="telegram_get_unread_summary",
        description="Summarize unread policy-allowed chats with their latest messages and clickable permalinks.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_unread_summary(
        folder: str | None = None,
        max_chats: int = 15,
        messages_per_chat: int = 8,
        include_bots: bool = False,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_unread_summary",
            active_service.get_unread_summary(
                folder=folder,
                max_chats=max_chats,
                messages_per_chat=messages_per_chat,
                include_bots=include_bots,
            ),
        )

    @mcp.tool(
        name="telegram_get_messages",
        description="Read recent or filtered messages from a chat or forum topic without marking anything read.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_messages(
        chat: str | int,
        limit: int = 40,
        topic_id: int | None = None,
        before_id: int = 0,
        after_id: int = 0,
        since: str | None = None,
        until: str | None = None,
        from_user: str | int | None = None,
        include_reply_previews: bool = True,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_messages",
            active_service.get_messages(
                chat,
                limit=limit,
                topic_id=topic_id,
                before_id=before_id,
                after_id=after_id,
                since=since,
                until=until,
                from_user=from_user,
                include_reply_previews=include_reply_previews,
                max_chars=max_chars,
            ),
        )

    @mcp.tool(
        name="telegram_get_message_context",
        description="Fetch a target message along with surrounding before/after messages in chronological order.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_message_context(
        chat: str | int,
        message_id: int,
        before: int = 5,
        after: int = 5,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_message_context",
            active_service.get_message_context(
                chat,
                message_id,
                before=before,
                after=after,
                max_chars=max_chars,
            ),
        )

    @mcp.tool(
        name="telegram_get_message_thread",
        description="Fetch comments or reply-chain thread messages for a channel post, forum topic, or group message.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_message_thread(
        chat: str | int,
        message_id: int,
        limit: int = 50,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_message_thread",
            active_service.get_message_thread(
                chat,
                message_id,
                limit=limit,
                max_chars=max_chars,
            ),
        )

    @mcp.tool(
        name="telegram_get_message_by_link",
        description="Parse a t.me message/topic/comment link and fetch the target message with surrounding context.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_message_by_link(
        url: str,
        context_before: int = 2,
        context_after: int = 2,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_message_by_link",
            active_service.get_message_by_link(
                url,
                context_before=context_before,
                context_after=context_after,
                max_chars=max_chars,
            ),
        )

    @mcp.tool(
        name="telegram_get_pinned_messages",
        description="Fetch pinned messages in a policy-allowed chat.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_get_pinned_messages(
        chat: str | int,
        limit: int = 20,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_get_pinned_messages",
            active_service.get_pinned_messages(chat, limit=limit, max_chars=max_chars),
        )

    @mcp.tool(
        name="telegram_list_participants",
        description="List participants in a chat or group with optional name/username filter.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_list_participants(
        chat: str | int,
        query: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_list_participants",
            active_service.list_participants(chat, query=query, limit=limit),
        )

    @mcp.tool(
        name="telegram_search_messages",
        description="Live-search Telegram messages within a chat (or forum topic), across a folder, or globally (post-filtered by policy).",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_search_messages(
        query: str,
        chat: str | int | None = None,
        folder: str | None = None,
        topic_id: int | None = None,
        from_user: str | int | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 40,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_search_messages",
            active_service.search_messages(
                query,
                chat=chat,
                folder=folder,
                topic_id=topic_id,
                from_user=from_user,
                since=since,
                until=until,
                limit=limit,
                max_chars=max_chars,
            ),
        )

    @mcp.tool(
        name="telegram_sync_index",
        description="Incrementally sync recent policy-allowed chats into the local SQLite FTS5 search index.",
        annotations=_LOCAL_WRITE_ANNOTATIONS,
    )
    async def telegram_sync_index(
        chat: str | int | None = None,
        folder: str | None = None,
        days: int = 14,
        limit_per_chat: int = 500,
        max_chats: int = 30,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_sync_index",
            active_service.sync_index(
                chat=chat,
                folder=folder,
                days=days,
                limit_per_chat=limit_per_chat,
                max_chats=max_chats,
            ),
        )

    @mcp.tool(
        name="telegram_search_index",
        description="Fast offline full-text and metadata search across the local SQLite FTS5 message archive (policy-filtered).",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_search_index(
        query: str = "",
        chat: str | int | None = None,
        folder: str | None = None,
        from_user: str | None = None,
        since: str | None = None,
        until: str | None = None,
        has_media: bool | None = None,
        has_links: bool | None = None,
        limit: int = 40,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_search_index",
            active_service.search_index(
                query,
                chat=chat,
                folder=folder,
                from_user=from_user,
                since=since,
                until=until,
                has_media=has_media,
                has_links=has_links,
                limit=limit,
            ),
        )

    @mcp.tool(
        name="telegram_index_stats",
        description="Return local FTS5 archive counts and sync status filtered to policy-visible chats.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_index_stats() -> dict[str, Any]:
        return await _run_tool("telegram_index_stats", active_service.index_stats())

    @mcp.tool(
        name="telegram_download_media",
        description="Download a media attachment from a message with size limits and safe path validation.",
        annotations=_LOCAL_WRITE_ANNOTATIONS,
    )
    async def telegram_download_media(
        chat: str | int,
        message_id: int,
        output_path: str | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_download_media",
            active_service.download_media(chat, message_id, output_path=output_path),
        )

    @mcp.tool(
        name="telegram_list_drafts",
        description="List active server-side Telegram message drafts across policy-allowed chats.",
        annotations=_READ_ANNOTATIONS,
    )
    async def telegram_list_drafts() -> dict[str, Any]:
        return await _run_tool("telegram_list_drafts", active_service.list_drafts())

    @mcp.tool(
        name="telegram_save_draft",
        description="Save or clear a server-side Telegram draft in a chat or forum topic WITHOUT sending it (requires read_and_draft or read_draft_and_send mode; pass clear=True to remove).",
        annotations=_DRAFT_ANNOTATIONS,
    )
    async def telegram_save_draft(
        chat: str | int,
        text: str = "",
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
        clear: bool = False,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_save_draft",
            active_service.save_draft(
                chat,
                text,
                reply_to_msg_id=reply_to_msg_id,
                topic_id=topic_id,
                link_preview=link_preview,
                clear=clear,
            ),
        )

    @mcp.tool(
        name="telegram_send_message",
        description="Send a Telegram message immediately (requires read_draft_and_send mode and send_allowlist approval if configured).",
        annotations=_SEND_ANNOTATIONS,
    )
    async def telegram_send_message(
        chat: str | int,
        text: str,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
    ) -> dict[str, Any]:
        return await _run_tool(
            "telegram_send_message",
            active_service.send_message(
                chat,
                text,
                reply_to_msg_id=reply_to_msg_id,
                topic_id=topic_id,
                link_preview=link_preview,
            ),
        )

    return mcp


def main() -> None:
    """Run the Telegram MCP server over stdio."""
    _configure_stderr_logging()
    build_server().run()


if __name__ == "__main__":
    main()
