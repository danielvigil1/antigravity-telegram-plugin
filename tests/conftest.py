"""Shared fixtures and FakeTelegramBackend test double for antigravity-telegram-mcp."""

from __future__ import annotations

import hashlib
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from telegram_mcp.config import (
    EntityResolutionError,
    PolicyConfig,
    SafetyMode,
    save_policy,
)
from telegram_mcp.formatting import safe_truncate
from telegram_mcp.index_db import IndexDB
from telegram_mcp.links import build_message_permalink
from telegram_mcp.policy import PolicyEngine
from telegram_mcp.service import TelegramService


class FakeTelegramBackend:
    """In-memory TelegramBackend double covering forums, channels, DMs, drafts, media, and threads."""

    def __init__(self, *, authenticated: bool = True, configured: bool = True) -> None:
        self.configured = configured
        self.authenticated = authenticated
        self.me = {
            "id": 9999,
            "name": "Trader One",
            "username": "trader_one",
            "phone": "+10000000000",
        }
        self.folders: list[dict[str, Any]] = [
            {"id": 2, "title": "Trading", "emoticon": "📈", "is_chatlist": False, "chat_ids": [-1002001, -1002002, 3001, 3003, 3004]},
            {"id": 3, "title": "News", "emoticon": "🗞", "is_chatlist": False, "chat_ids": [-1002002]},
            {"id": 4, "title": "Personal", "emoticon": "🏠", "is_chatlist": False, "chat_ids": [3002]},
        ]
        self.dialogs: list[dict[str, Any]] = [
            {
                "chat_id": -1002001,
                "title": "Macro & Perps Forum",
                "username": "macro_perps",
                "chat_type": "forum",
                "is_forum": True,
                "unread_count": 3,
                "unread_mentions_count": 1,
                "archived": False,
                "pinned": True,
                "folders": ["Trading"],
                "last_message_date_utc": "2026-12-09T11:30:00Z",
                "is_self": False,
                "member_count": 48,
                "description": "Perps positioning and macro catalysts",
                "linked_chat_id": None,
            },
            {
                "chat_id": -1002002,
                "title": "Alpha Research Wire",
                "username": "alpha_wire",
                "chat_type": "channel",
                "is_forum": False,
                "unread_count": 1,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": ["Trading", "News"],
                "last_message_date_utc": "2026-12-09T10:15:00Z",
                "is_self": False,
                "member_count": 1200,
                "description": "Primary catalyst & flow feed",
                "linked_chat_id": -1002003,
            },
            {
                "chat_id": -1002003,
                "title": "Alpha Wire Comments",
                "username": None,
                "chat_type": "supergroup",
                "is_forum": False,
                "unread_count": 0,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": [],
                "last_message_date_utc": "2026-12-09T10:20:00Z",
                "is_self": False,
                "member_count": 350,
                "description": "Linked comment group",
                "linked_chat_id": -1002002,
            },
            {
                "chat_id": 3001,
                "title": "Alice Desk",
                "username": "alice_desk",
                "chat_type": "dm",
                "is_forum": False,
                "unread_count": 2,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": ["Trading"],
                "last_message_date_utc": "2026-12-09T11:45:00Z",
                "is_self": False,
            },
            {
                "chat_id": 3002,
                "title": "Private Family Chat",
                "username": "private_family",
                "chat_type": "dm",
                "is_forum": False,
                "unread_count": 5,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": ["Personal"],
                "last_message_date_utc": "2026-12-09T12:00:00Z",
                "is_self": False,
            },
            {
                "chat_id": 3003,
                "title": "Desk Alert Bot",
                "username": "desk_alert_bot",
                "chat_type": "bot",
                "is_forum": False,
                "unread_count": 4,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": ["Trading"],
                "last_message_date_utc": "2026-12-09T09:50:00Z",
                "is_self": False,
            },
            {
                "chat_id": 3004,
                "title": "Archived Desk",
                "username": "archived_desk",
                "chat_type": "supergroup",
                "is_forum": False,
                "unread_count": 1,
                "unread_mentions_count": 0,
                "archived": True,
                "pinned": False,
                "folders": ["Trading"],
                "last_message_date_utc": "2026-12-01T09:00:00Z",
                "is_self": False,
            },
            {
                "chat_id": 9999,
                "title": "Saved Messages",
                "username": "trader_one",
                "chat_type": "dm",
                "is_forum": False,
                "unread_count": 0,
                "unread_mentions_count": 0,
                "archived": False,
                "pinned": False,
                "folders": [],
                "last_message_date_utc": "2026-12-09T08:00:00Z",
                "is_self": True,
            },
        ]
        self.topics: dict[int, list[dict[str, Any]]] = {
            -1002001: [
                {"topic_id": 10, "title": "Perps", "unread_count": 2, "top_message_id": 103, "closed": False, "pinned": True, "date_utc": "2026-12-09T11:30:00Z"},
                {"topic_id": 20, "title": "Macro", "unread_count": 1, "top_message_id": 202, "closed": False, "pinned": False, "date_utc": "2026-12-09T11:00:00Z"},
            ]
        }
        now_iso = datetime.now(UTC)
        t_minus_2h = (now_iso - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_minus_1h = (now_iso - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_minus_30m = (now_iso - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

        self.messages: dict[int, list[dict[str, Any]]] = {
            -1002001: [
                {
                    "message_id": 101,
                    "chat_id": -1002001,
                    "chat_title": "Macro & Perps Forum",
                    "topic_id": 10,
                    "date_utc": t_minus_2h,
                    "edit_date_utc": None,
                    "sender": {"id": 501, "name": "Bob Quant", "username": "bob_quant", "is_bot": False},
                    "text": "Funding flipped positive on $HYPE HYPE/USDC perps, OI rising.",
                    "text_truncated": False,
                    "full_text_length": 60,
                    "links": [],
                    "cashtags": ["$HYPE"],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": {"message_id": None, "topic_id": 10, "quote_text": None, "preview": None},
                    "forward": None,
                    "media": {"type": "photo", "mime_type": "image/png", "filename": "hype_oi_chart.png", "size_bytes": 128000},
                    "poll": None,
                    "reactions": [{"emoji": "🔥", "count": 5}],
                    "grouped_id": 7001,
                    "views": None,
                    "forwards_count": None,
                    "pinned": True,
                    "permalink": "https://t.me/macro_perps/10/101",
                },
                {
                    "message_id": 102,
                    "chat_id": -1002001,
                    "chat_title": "Macro & Perps Forum",
                    "topic_id": 10,
                    "date_utc": t_minus_1h,
                    "edit_date_utc": None,
                    "sender": {"id": 502, "name": "Carol Risk", "username": "carol_risk", "is_bot": False},
                    "text": "Attached PDF memo for $BTC basis trade. Contract 0xdeadbeef123456.",
                    "text_truncated": False,
                    "full_text_length": 71,
                    "links": ["https://research.example.com/basis"],
                    "cashtags": ["$BTC"],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": {"message_id": 101, "topic_id": 10, "quote_text": "OI rising", "preview": None},
                    "forward": None,
                    "media": {"type": "document", "mime_type": "application/pdf", "filename": "btc_basis.pdf", "size_bytes": 2_000_000},
                    "poll": None,
                    "reactions": [{"emoji": "👍", "count": 3}],
                    "grouped_id": None,
                    "views": None,
                    "forwards_count": None,
                    "pinned": False,
                    "permalink": "https://t.me/macro_perps/10/102",
                },
                {
                    "message_id": 103,
                    "chat_id": -1002001,
                    "chat_title": "Macro & Perps Forum",
                    "topic_id": 10,
                    "date_utc": t_minus_30m,
                    "edit_date_utc": None,
                    "sender": {"id": 501, "name": "Bob Quant", "username": "bob_quant", "is_bot": False},
                    "text": "Agreed, watching $BTC 105k level closely.",
                    "text_truncated": False,
                    "full_text_length": 41,
                    "links": [],
                    "cashtags": ["$BTC"],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": {"message_id": 102, "topic_id": 10, "quote_text": None, "preview": None},
                    "forward": None,
                    "media": None,
                    "poll": None,
                    "reactions": [],
                    "grouped_id": None,
                    "views": None,
                    "forwards_count": None,
                    "pinned": False,
                    "permalink": "https://t.me/macro_perps/10/103",
                },
                {
                    "message_id": 202,
                    "chat_id": -1002001,
                    "chat_title": "Macro & Perps Forum",
                    "topic_id": 20,
                    "date_utc": t_minus_1h,
                    "edit_date_utc": None,
                    "sender": {"id": 502, "name": "Carol Risk", "username": "carol_risk", "is_bot": False},
                    "text": "CPI release tomorrow at 08:30 ET #macro.",
                    "text_truncated": False,
                    "full_text_length": 40,
                    "links": [],
                    "cashtags": [],
                    "hashtags": ["#macro"],
                    "mentions": [],
                    "reply_to": {"message_id": None, "topic_id": 20, "quote_text": None, "preview": None},
                    "forward": None,
                    "media": {"type": "poll"},
                    "poll": {"question": "CPI print?", "closed": False, "total_voters": 12, "options": [{"text": "Hot", "voters": 4}, {"text": "Cool", "voters": 8}]},
                    "reactions": [],
                    "grouped_id": None,
                    "views": None,
                    "forwards_count": None,
                    "pinned": False,
                    "permalink": "https://t.me/macro_perps/20/202",
                },
            ],
            -1002002: [
                {
                    "message_id": 50,
                    "chat_id": -1002002,
                    "chat_title": "Alpha Research Wire",
                    "topic_id": None,
                    "date_utc": t_minus_1h,
                    "edit_date_utc": None,
                    "sender": {"id": -1002002, "name": "Alpha Research Wire", "username": "alpha_wire", "is_bot": False},
                    "text": "Forwarded catalyst: Treasury buyback schedule updated for $BTC ETFs.",
                    "text_truncated": False,
                    "full_text_length": 67,
                    "links": ["https://news.example.com/buyback"],
                    "cashtags": ["$BTC"],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": None,
                    "forward": {"from_name": "Rates Wire", "from_id": -1009999, "channel_post_id": 88, "orig_date_utc": "2026-12-08T18:00:00Z"},
                    "media": {"type": "document", "mime_type": "video/mp4", "filename": "huge_video.mp4", "size_bytes": 80 * 1024 * 1024},
                    "poll": None,
                    "reactions": [{"emoji": "🚀", "count": 19}],
                    "grouped_id": None,
                    "views": 2400,
                    "forwards_count": 55,
                    "pinned": True,
                    "permalink": "https://t.me/alpha_wire/50",
                }
            ],
            -1002003: [
                {
                    "message_id": 800,
                    "chat_id": -1002003,
                    "chat_title": "Alpha Wire Comments",
                    "topic_id": None,
                    "date_utc": t_minus_30m,
                    "edit_date_utc": None,
                    "sender": {"id": 501, "name": "Bob Quant", "username": "bob_quant", "is_bot": False},
                    "text": "Discussion comment on post 50.",
                    "text_truncated": False,
                    "full_text_length": 30,
                    "links": [],
                    "cashtags": [],
                    "hashtags": [],
                    "mentions": [],
                    "reply_to": {"message_id": 50, "topic_id": None, "quote_text": None, "preview": None},
                    "forward": None,
                    "media": None,
                    "poll": None,
                    "reactions": [],
                    "grouped_id": None,
                    "views": None,
                    "forwards_count": None,
                    "pinned": False,
                    "permalink": "https://t.me/c/2003/800",
                }
            ],
            3001: [
                {
                    "message_id": 10,
                    "chat_id": 3001,
                    "chat_title": "Alice Desk",
                    "topic_id": None,
                    "date_utc": t_minus_30m,
                    "edit_date_utc": None,
                    "sender": {"id": 3001, "name": "Alice Desk", "username": "alice_desk", "is_bot": False},
                    "text": "Can you check $BTC funding before NY open?",
                    "text_truncated": False,
                    "full_text_length": 41,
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
                    "pinned": False,
                    "permalink": None,
                }
            ],
            3002: [
                {
                    "message_id": 77,
                    "chat_id": 3002,
                    "chat_title": "Private Family Chat",
                    "topic_id": None,
                    "date_utc": t_minus_30m,
                    "edit_date_utc": None,
                    "sender": {"id": 3002, "name": "Private Family Chat", "username": "private_family", "is_bot": False},
                    "text": "Secret family PIN is 998877 and $BTC secret note.",
                    "text_truncated": False,
                    "full_text_length": 49,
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
                    "pinned": False,
                    "permalink": None,
                }
            ],
            3003: [
                {
                    "message_id": 5,
                    "chat_id": 3003,
                    "chat_title": "Desk Alert Bot",
                    "topic_id": None,
                    "date_utc": t_minus_1h,
                    "edit_date_utc": None,
                    "sender": {"id": 3003, "name": "Desk Alert Bot", "username": "desk_alert_bot", "is_bot": True},
                    "text": "BOT ALERT: $BTC crossed 104,000.",
                    "text_truncated": False,
                    "full_text_length": 32,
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
                    "pinned": False,
                    "permalink": None,
                }
            ],
            3004: [
                {
                    "message_id": 9,
                    "chat_id": 3004,
                    "chat_title": "Archived Desk",
                    "topic_id": None,
                    "date_utc": "2026-12-01T09:00:00Z",
                    "edit_date_utc": None,
                    "sender": {"id": 501, "name": "Bob Quant", "username": "bob_quant", "is_bot": False},
                    "text": "Old archived $BTC discussion.",
                    "text_truncated": False,
                    "full_text_length": 29,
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
                    "pinned": False,
                    "permalink": "https://t.me/archived_desk/9",
                }
            ],
            9999: [],
        }
        self.participants: dict[int, list[dict[str, Any]]] = {
            -1002001: [
                {"id": 501, "name": "Bob Quant", "username": "bob_quant", "is_bot": False, "role": "admin"},
                {"id": 502, "name": "Carol Risk", "username": "carol_risk", "is_bot": False, "role": "member"},
            ]
        }
        self.drafts: list[dict[str, Any]] = [
            {
                "chat_id": 3001,
                "chat_title": "Alice Desk",
                "chat_username": "alice_desk",
                "chat_type": "dm",
                "text": "Checking $BTC funding now",
                "date_utc": t_minus_30m,
                "reply_to_msg_id": 10,
                "topic_id": None,
                "link_preview": True,
            },
            {
                "chat_id": 3002,
                "chat_title": "Private Family Chat",
                "chat_username": "private_family",
                "chat_type": "dm",
                "text": "Private draft",
                "date_utc": t_minus_30m,
                "reply_to_msg_id": None,
                "topic_id": None,
                "link_preview": True,
            },
        ]
        self.saved_draft_calls: list[dict[str, Any]] = []
        self.sent_message_calls: list[dict[str, Any]] = []
        self.closed = False

    def _find_dialog(self, chat_id: int) -> dict[str, Any]:
        for d in self.dialogs:
            if int(d["chat_id"]) == int(chat_id):
                return d
        raise EntityResolutionError(f"Chat {chat_id} not found.")

    async def status_info(self) -> dict[str, Any]:
        return {
            "configured": self.configured,
            "authenticated": self.authenticated,
            "me": deepcopy(self.me) if self.authenticated else None,
            "error": None if self.authenticated else "Not signed in.",
        }

    async def list_folders(self) -> list[dict[str, Any]]:
        return deepcopy(self.folders)

    async def list_dialogs(
        self,
        *,
        limit: int | None = None,
        include_archived: bool = True,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        dlgs = [d for d in self.dialogs if include_archived or not d.get("archived")]
        if limit is not None:
            dlgs = dlgs[:limit]
        return deepcopy(dlgs)

    async def resolve_chat(
        self,
        chat: str | int,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        text = str(chat).strip()
        if text == "me":
            return deepcopy(self._find_dialog(9999))
        if text.lstrip("-").isdigit():
            target_id = int(text)
            for d in self.dialogs:
                if int(d["chat_id"]) == target_id:
                    return deepcopy(d)
                if str(d["chat_id"]).startswith("-100") and str(d["chat_id"])[4:] == str(target_id):
                    return deepcopy(d)
            raise EntityResolutionError(f"Chat {chat!r} not found.")

        handle = text.lstrip("@").casefold()
        for d in self.dialogs:
            if (d.get("username") or "").casefold() == handle:
                return deepcopy(d)
        exact = [d for d in self.dialogs if (d.get("title") or "").casefold() == text.casefold()]
        if len(exact) == 1:
            return deepcopy(exact[0])
        partial = [d for d in self.dialogs if text.casefold() in (d.get("title") or "").casefold()]
        if len(partial) == 1:
            return deepcopy(partial[0])
        if len(partial) > 1:
            raise EntityResolutionError(
                f"Ambiguous chat query {chat!r}.",
                candidates=[{"chat_id": d["chat_id"], "title": d["title"]} for d in partial],
            )
        raise EntityResolutionError(f"Chat {chat!r} not found.")

    async def get_chat_info(self, chat: str | int) -> dict[str, Any]:
        return await self.resolve_chat(chat)

    async def list_forum_topics(
        self,
        chat_id: int,
        *,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        topics = deepcopy(self.topics.get(int(chat_id), []))
        if query:
            q = query.casefold()
            topics = [t for t in topics if q in t["title"].casefold()]
        return topics[:limit]

    async def get_messages(
        self,
        chat_id: int,
        *,
        limit: int = 50,
        topic_id: int | None = None,
        before_id: int = 0,
        after_id: int = 0,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        from_user: str | int | None = None,
        search: str | None = None,
        pinned_only: bool = False,
        ids: list[int] | None = None,
        max_chars: int = 2000,
    ) -> list[dict[str, Any]]:
        msgs = deepcopy(self.messages.get(int(chat_id), []))
        if ids is not None:
            id_set = {int(i) for i in ids}
            selected = [m for m in msgs if int(m["message_id"]) in id_set]
        else:
            selected = msgs
            if topic_id is not None:
                selected = [m for m in selected if m.get("topic_id") == topic_id]
            if before_id > 0:
                selected = [m for m in selected if int(m["message_id"]) < before_id]
            if after_id > 0:
                selected = [m for m in selected if int(m["message_id"]) > after_id]
            if pinned_only:
                selected = [m for m in selected if m.get("pinned")]
            if since_utc is not None:
                selected = [
                    m for m in selected
                    if datetime.fromisoformat(m["date_utc"].replace("Z", "+00:00")) >= since_utc
                ]
            if until_utc is not None:
                selected = [
                    m for m in selected
                    if datetime.fromisoformat(m["date_utc"].replace("Z", "+00:00")) <= until_utc
                ]
            if from_user is not None:
                fu = str(from_user).strip().lstrip("@").casefold()
                selected = [
                    m for m in selected
                    if fu in str(m["sender"].get("username") or "").casefold()
                    or fu in str(m["sender"].get("name") or "").casefold()
                    or str(m["sender"].get("id")) == str(from_user).strip()
                ]
            if search:
                q = search.casefold()
                selected = [m for m in selected if q in str(m.get("text") or "").casefold()]
            selected.sort(key=lambda m: int(m["message_id"]), reverse=True)
            selected = selected[:limit]

        for m in selected:
            trunc, was_t, full_l = safe_truncate(m["text"], max_chars)
            m["text"] = trunc
            m["text_truncated"] = was_t
            m["full_text_length"] = full_l
        return selected

    async def get_message_thread(
        self,
        chat_id: int,
        message_id: int,
        *,
        limit: int = 50,
        max_chars: int = 2000,
    ) -> dict[str, Any]:
        root_list = await self.get_messages(chat_id, ids=[message_id], max_chars=max_chars)
        if not root_list:
            raise EntityResolutionError(f"Message {message_id} not found.")
        root = root_list[0]
        dlg = self._find_dialog(chat_id)
        linked = dlg.get("linked_chat_id")
        if linked and int(chat_id) == -1002002:
            comments = [
                m for m in deepcopy(self.messages.get(int(linked), []))
                if (m.get("reply_to") or {}).get("message_id") == message_id
            ]
            return {"root_message": root, "thread_chat_id": int(linked), "messages": comments[:limit]}

        replies = [
            m for m in deepcopy(self.messages.get(int(chat_id), []))
            if (m.get("reply_to") or {}).get("message_id") == message_id or int(m["message_id"]) == message_id
        ]
        replies.sort(key=lambda m: int(m["message_id"]))
        return {"root_message": root, "thread_chat_id": int(chat_id), "messages": replies[:limit]}

    async def search_global_messages(
        self,
        query: str,
        *,
        limit: int = 40,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        max_chars: int = 2000,
    ) -> list[dict[str, Any]]:
        q = query.casefold()
        hits: list[dict[str, Any]] = []
        for _cid, msgs in self.messages.items():
            for m in msgs:
                if q in str(m.get("text") or "").casefold():
                    dt = datetime.fromisoformat(m["date_utc"].replace("Z", "+00:00"))
                    if since_utc and dt < since_utc:
                        continue
                    if until_utc and dt > until_utc:
                        continue
                    copy_m = deepcopy(m)
                    trunc, was_t, full_l = safe_truncate(copy_m["text"], max_chars)
                    copy_m["text"] = trunc
                    copy_m["text_truncated"] = was_t
                    copy_m["full_text_length"] = full_l
                    hits.append(copy_m)
        hits.sort(key=lambda m: str(m.get("date_utc") or ""), reverse=True)
        return hits[:limit]

    async def list_participants(
        self,
        chat_id: int,
        *,
        query: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        parts = deepcopy(self.participants.get(int(chat_id), []))
        if query:
            q = query.casefold()
            parts = [
                p for p in parts
                if q in str(p.get("name") or "").casefold() or q in str(p.get("username") or "").casefold()
            ]
        return parts[:limit]

    async def download_media(
        self,
        chat_id: int,
        message_id: int,
        target_path: Path,
        *,
        max_bytes: int,
    ) -> dict[str, Any]:
        msgs = await self.get_messages(chat_id, ids=[message_id])
        if not msgs:
            raise EntityResolutionError(f"Message {message_id} not found.")
        payload = b"FAKE_CHART_PNG_PAYLOAD"
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(payload)
        return {
            "path": str(target_path),
            "size_bytes": len(payload),
            "mime_type": (msgs[0].get("media") or {}).get("mime_type"),
            "media_type": (msgs[0].get("media") or {}).get("type"),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    async def list_drafts(self) -> list[dict[str, Any]]:
        return deepcopy(self.drafts)

    async def save_draft(
        self,
        chat_id: int,
        text: str = "",
        *,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
        clear: bool = False,
    ) -> dict[str, Any]:
        dlg = self._find_dialog(chat_id)
        if clear:
            self.drafts = [
                d
                for d in self.drafts
                if not (
                    int(d.get("chat_id", 0)) == int(chat_id)
                    and (topic_id is None or d.get("topic_id") == topic_id)
                )
            ]
            cleared = {
                "chat_id": int(chat_id),
                "cleared": True,
                "reply_to_msg_id": reply_to_msg_id,
                "topic_id": topic_id,
            }
            self.saved_draft_calls.append(cleared)
            return cleared

        draft = {
            "chat_id": int(chat_id),
            "chat_title": dlg["title"],
            "chat_username": dlg.get("username"),
            "text": text,
            "date_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reply_to_msg_id": reply_to_msg_id,
            "topic_id": topic_id,
            "link_preview": link_preview,
        }
        self.drafts = [
            d
            for d in self.drafts
            if not (int(d.get("chat_id", 0)) == int(chat_id) and d.get("topic_id") == topic_id)
        ]
        self.drafts.append(deepcopy(draft))
        self.saved_draft_calls.append(draft)
        return draft

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
    ) -> dict[str, Any]:
        dlg = self._find_dialog(chat_id)
        new_id = max((int(m["message_id"]) for m in self.messages.get(int(chat_id), [])), default=0) + 1
        msg = {
            "message_id": new_id,
            "chat_id": int(chat_id),
            "chat_title": dlg["title"],
            "topic_id": topic_id,
            "date_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "edit_date_utc": None,
            "sender": deepcopy(self.me),
            "text": text,
            "text_truncated": False,
            "full_text_length": len(text),
            "links": [],
            "cashtags": [],
            "hashtags": [],
            "mentions": [],
            "reply_to": {"message_id": reply_to_msg_id, "topic_id": topic_id, "quote_text": None, "preview": None}
            if (reply_to_msg_id or topic_id)
            else None,
            "forward": None,
            "media": None,
            "poll": None,
            "reactions": [],
            "grouped_id": None,
            "views": None,
            "forwards_count": None,
            "permalink": build_message_permalink(int(chat_id), new_id, dlg.get("username"), topic_id),
        }
        self.messages.setdefault(int(chat_id), []).append(msg)
        self.sent_message_calls.append(msg)
        return msg

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_backend() -> FakeTelegramBackend:
    return FakeTelegramBackend()


@pytest.fixture
def make_service(tmp_path: Path, fake_backend: FakeTelegramBackend):
    def _factory(policy: PolicyConfig | None = None, *, use_live_policy_file: bool = True) -> TelegramService:
        data_dir = tmp_path / "tg_data"
        data_dir.mkdir(parents=True, exist_ok=True)
        policy_path = data_dir / "policy.json"
        active_policy = policy or PolicyConfig(
            mode=SafetyMode.READ_AND_DRAFT,
            deny_chats=["3002"],
        )
        if use_live_policy_file:
            save_policy(active_policy, policy_path)
        db = IndexDB(data_dir / "index.sqlite")
        return TelegramService(
            backend=fake_backend,
            policy_engine=PolicyEngine(active_policy),
            index_db=db,
            downloads_dir=data_dir / "downloads",
            policy_path=policy_path if use_live_policy_file else None,
            credentials_path=data_dir / "credentials.json",
            session_file_path=data_dir / "telegram.session",
        )

    return _factory
