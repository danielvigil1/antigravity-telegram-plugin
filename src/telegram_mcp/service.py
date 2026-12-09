"""Core Telegram MCP application service with fail-closed policy enforcement."""

from __future__ import annotations

import inspect
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .client import TelegramBackend
from .config import (
    ConfigurationError,
    EntityResolutionError,
    NotAuthenticatedError,
    PolicyConfig,
    PolicyViolationError,
    TelegramMCPError,
    load_policy,
)
from .formatting import safe_truncate, to_utc_iso
from .index_db import IndexDB
from .links import parse_telegram_link
from .policy import DM_CHAT_TYPES, GROUP_CHAT_TYPES, PolicyEngine

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_iso_datetime(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Date filter must be an ISO-8601 string.")
    cleaned = value.strip()
    if not cleaned:
        return None
    if end_of_day and _DATE_ONLY_RE.fullmatch(cleaned):
        return datetime.fromisoformat(f"{cleaned}T23:59:59+00:00")
    if _DATE_ONLY_RE.fullmatch(cleaned):
        return datetime.fromisoformat(f"{cleaned}T00:00:00+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"Invalid ISO date/timestamp {value!r}. Expected YYYY-MM-DD or ISO-8601 timestamp."
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _resolve_max_chars(max_chars: int | None, policy: PolicyConfig) -> int:
    if max_chars is None:
        return policy.default_max_chars
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 50:
        raise ValueError("max_chars must be an integer >= 50.")
    return min(max_chars, 50000)


def _clamp_limit(limit: int, *, minimum: int = 1, maximum: int = 500, name: str = "limit") -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return min(limit, maximum)


def _enforce_msg_max_chars(msg: dict[str, Any], max_chars: int) -> dict[str, Any]:
    out = dict(msg)
    text = str(out.get("text") or "")
    trunc, was_trunc, full_len = safe_truncate(text, max_chars)
    out["text"] = trunc
    out["text_truncated"] = bool(out.get("text_truncated") or was_trunc)
    out["full_text_length"] = max(int(out.get("full_text_length") or full_len), full_len)
    return out


def _matches_chat_type_filter(chat_type: str, target_filter: str) -> bool:
    ctype = (chat_type or "").strip().casefold()
    wanted = target_filter.strip().casefold()
    if wanted == "group":
        return ctype in GROUP_CHAT_TYPES
    if wanted in {"dm", "private", "user"}:
        return ctype in DM_CHAT_TYPES
    return ctype == wanted


def _matches_sender_filter(msg: dict[str, Any], from_user: str | int) -> bool:
    sender = msg.get("sender") if isinstance(msg.get("sender"), dict) else {}
    target = str(from_user).strip()
    if not target:
        return True
    handle = target.lstrip("@").casefold()
    if re.fullmatch(r"-?\d+", target) and sender.get("id") is not None:
        return int(sender["id"]) == int(target)
    s_username = (sender.get("username") or "").lstrip("@").casefold()
    if s_username and s_username == handle:
        return True
    s_name = (sender.get("name") or "").strip().casefold()
    return bool(s_name and (s_name == target.casefold() or handle in s_name))


class TelegramService:
    """High-level orchestration layer enforcing PolicyEngine before and after MTProto/FTS5 calls."""

    def __init__(
        self,
        backend: TelegramBackend,
        policy_engine: PolicyEngine,
        index_db: IndexDB,
        downloads_dir: Path,
        policy_path: Path | None = None,
        credentials_path: Path | None = None,
        session_file_path: Path | None = None,
    ) -> None:
        self.backend = backend
        self._static_policy_engine = policy_engine
        self.index_db = index_db
        self.downloads_dir = Path(downloads_dir)
        self.policy_path = policy_path
        self.credentials_path = credentials_path
        self.session_file_path = session_file_path

    def _current_policy_engine(self) -> PolicyEngine:
        if self.policy_path is not None:
            return PolicyEngine(load_policy(self.policy_path))
        return self._static_policy_engine

    @staticmethod
    def _is_chat_meta_allowed(
        engine: PolicyEngine,
        chat_meta: dict[str, Any],
        *,
        include_archived_override: bool = False,
    ) -> tuple[bool, str]:
        return engine.is_chat_allowed(
            chat_id=int(chat_meta["chat_id"]),
            username=chat_meta.get("username"),
            chat_type=str(chat_meta.get("chat_type") or ""),
            archived=bool(chat_meta.get("archived", False)),
            folder_names=chat_meta.get("folders") or [],
            include_archived_override=include_archived_override,
            is_self=bool(chat_meta.get("is_self", False)),
        )

    @staticmethod
    def _require_chat_meta_allowed(
        engine: PolicyEngine,
        chat_meta: dict[str, Any],
        *,
        include_archived_override: bool = False,
    ) -> None:
        engine.require_chat_allowed(
            chat_id=int(chat_meta["chat_id"]),
            username=chat_meta.get("username"),
            chat_type=str(chat_meta.get("chat_type") or ""),
            archived=bool(chat_meta.get("archived", False)),
            folder_names=chat_meta.get("folders") or [],
            include_archived_override=include_archived_override,
            is_self=bool(chat_meta.get("is_self", False)),
        )

    async def _resolve_allowed_chat(
        self,
        engine: PolicyEngine,
        chat: str | int,
        *,
        include_archived_override: bool = False,
    ) -> dict[str, Any]:
        try:
            chat_meta = await self.backend.resolve_chat(chat)
        except EntityResolutionError as exc:
            if not exc.candidates:
                raise
            dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
            dialogs_by_id = {int(d["chat_id"]): d for d in dialogs}
            allowed_metas: list[dict[str, Any]] = []
            for cand in exc.candidates:
                cid = cand.get("chat_id")
                if cid is None:
                    continue
                meta = dialogs_by_id.get(int(cid)) or cand
                if self._is_chat_meta_allowed(
                    engine, meta, include_archived_override=include_archived_override
                )[0]:
                    allowed_metas.append(meta)

            if not allowed_metas:
                raise EntityResolutionError(
                    f"Chat {chat!r} was not found in your allowed dialogs.",
                    remediation="Pass a numeric chat_id, @username, or run `telegram_list_chats`.",
                ) from exc
            if len(allowed_metas) == 1:
                return allowed_metas[0]
            raise EntityResolutionError(
                f"Multiple allowed chats match {chat!r}. Specify chat_id, exact title, or @username.",
                candidates=[
                    {
                        "chat_id": m["chat_id"],
                        "title": m.get("title"),
                        "username": m.get("username"),
                        "chat_type": m.get("chat_type"),
                    }
                    for m in allowed_metas[:15]
                ],
            ) from exc

        self._require_chat_meta_allowed(
            engine,
            chat_meta,
            include_archived_override=include_archived_override,
        )
        return chat_meta

    async def _enrich_reply_previews(
        self,
        chat_id: int,
        messages: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not messages:
            return messages
        by_id = {int(m["message_id"]): m for m in messages if m.get("message_id")}
        missing_ids: list[int] = []
        seen_missing: set[int] = set()

        for msg in messages:
            reply = msg.get("reply_to")
            if not isinstance(reply, dict):
                continue
            rid = reply.get("message_id")
            if rid is None or reply.get("preview") is not None:
                continue
            rid_int = int(rid)
            if rid_int > 0 and rid_int not in by_id and rid_int not in seen_missing:
                seen_missing.add(rid_int)
                missing_ids.append(rid_int)

        if missing_ids:
            fetched = await self.backend.get_messages(
                chat_id,
                ids=missing_ids[:50],
                max_chars=240,
            )
            for item in fetched:
                if item.get("message_id"):
                    by_id[int(item["message_id"])] = item

        for msg in messages:
            reply = msg.get("reply_to")
            if not isinstance(reply, dict) or reply.get("preview") is not None:
                continue
            rid = reply.get("message_id")
            if rid is None:
                continue
            target = by_id.get(int(rid))
            if target is not None:
                reply["preview"] = {
                    "message_id": int(target["message_id"]),
                    "sender": target.get("sender"),
                    "date_utc": target.get("date_utc"),
                    "text": safe_truncate(str(target.get("text") or ""), 200)[0],
                }
        return messages

    async def status(self) -> dict[str, Any]:
        try:
            backend_status = await self.backend.status_info()
        except Exception as exc:
            backend_status = {
                "configured": False,
                "authenticated": False,
                "me": None,
                "error": f"{type(exc).__name__}: {exc}",
            }

        policy_summary: dict[str, Any] | None = None
        policy_error: str | None = None
        engine: PolicyEngine | None = None
        try:
            engine = self._current_policy_engine()
            p = engine.policy
            policy_summary = {
                "mode": p.mode.value,
                "allow_chats_count": len(p.allow_chats),
                "deny_chats_count": len(p.deny_chats),
                "allow_folders": list(p.allow_folders),
                "send_allowlist": list(p.send_allowlist),
                "include_dms": p.include_dms,
                "include_bots": p.include_bots,
                "include_groups": p.include_groups,
                "include_channels": p.include_channels,
                "include_archived": p.include_archived,
                "max_media_download_mb": p.max_media_download_mb,
                "flood_wait_auto_sleep_sec": p.flood_wait_auto_sleep_sec,
                "default_max_chars": p.default_max_chars,
            }
        except (ConfigurationError, OSError) as exc:
            policy_error = str(exc)

        idx_summary: dict[str, Any]
        try:
            raw_stats = self.index_db.stats()
            idx_summary = {
                "db_path": raw_stats.get("db_path"),
                "db_size_bytes": raw_stats.get("db_size_bytes", 0),
                "total_chats": raw_stats.get("total_chats", 0),
                "total_messages": raw_stats.get("total_messages", 0),
                "oldest_date_utc": raw_stats.get("oldest_date_utc"),
                "newest_date_utc": raw_stats.get("newest_date_utc"),
            }
            if engine is not None and isinstance(raw_stats.get("chats"), list):
                visible_chats = [c for c in raw_stats["chats"] if self._is_chat_meta_allowed(engine, c)[0]]
                idx_summary["visible_chats"] = len(visible_chats)
                idx_summary["visible_messages"] = sum(
                    int(c.get("message_count", 0) or 0) for c in visible_chats
                )
        except Exception as exc:
            idx_summary = {"error": f"{type(exc).__name__}: {exc}"}

        configured = bool(backend_status.get("configured", False))
        authenticated = bool(backend_status.get("authenticated", False))
        next_steps: list[str] = []
        if not configured or not authenticated:
            next_steps.append(
                "Run `telegram-ctl login` in your terminal to configure API credentials and sign in."
            )
        if policy_error:
            next_steps.append(
                "Repair your corrupted policy.json or run `telegram-ctl config` to restore a valid safety policy."
            )

        return {
            "ok": True,
            "configured": configured,
            "authenticated": authenticated,
            "me": backend_status.get("me"),
            "error": backend_status.get("error"),
            "policy": policy_summary,
            "policy_error": policy_error,
            "index_stats": idx_summary,
            "next_steps": next_steps,
        }

    async def list_folders(self) -> dict[str, Any]:
        engine = self._current_policy_engine()
        folders = await self.backend.list_folders()
        dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
        visible_dialogs = [d for d in dialogs if self._is_chat_meta_allowed(engine, d)[0]]

        results: list[dict[str, Any]] = []
        for folder in folders:
            title = str(folder.get("title") or "")
            title_norm = title.strip().casefold()
            visible_count = sum(
                1
                for d in visible_dialogs
                if any(str(fn).strip().casefold() == title_norm for fn in d.get("folders", []))
            )
            results.append(
                {
                    "id": folder.get("id"),
                    "title": title,
                    "emoticon": folder.get("emoticon"),
                    "is_chatlist": bool(folder.get("is_chatlist", False)),
                    "visible_chats_count": visible_count,
                }
            )
        return {"ok": True, "total": len(results), "folders": results}

    async def list_chats(
        self,
        folder: str | None = None,
        chat_type: str | None = None,
        unread_only: bool = False,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=500)
        dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)

        visible = [
            d
            for d in dialogs
            if self._is_chat_meta_allowed(
                engine,
                d,
                include_archived_override=bool(include_archived),
            )[0]
        ]
        total_visible = len(visible)

        filtered = visible
        if folder is not None and folder.strip():
            folder_norm = folder.strip().casefold()
            filtered = [
                d
                for d in filtered
                if any(str(f).strip().casefold() == folder_norm for f in d.get("folders", []))
            ]

        if chat_type is not None and chat_type.strip():
            filtered = [
                d for d in filtered if _matches_chat_type_filter(str(d.get("chat_type") or ""), chat_type)
            ]

        if unread_only:
            filtered = [
                d
                for d in filtered
                if (int(d.get("unread_count", 0) or 0) > 0)
                or (int(d.get("unread_mentions_count", 0) or 0) > 0)
            ]

        if query is not None and query.strip():
            q_norm = query.strip().casefold()
            filtered = [
                d
                for d in filtered
                if q_norm in str(d.get("title") or "").casefold()
                or q_norm in str(d.get("username") or "").casefold()
            ]

        sliced = filtered[:bounded_limit]
        return {
            "ok": True,
            "total_visible": total_visible,
            "filtered_count": len(filtered),
            "returned": len(sliced),
            "chats": sliced,
        }

    async def get_chat_info(self, chat: str | int) -> dict[str, Any]:
        engine = self._current_policy_engine()
        allowed_meta = await self._resolve_allowed_chat(engine, chat)
        info = await self.backend.get_chat_info(int(allowed_meta["chat_id"]))
        self._require_chat_meta_allowed(engine, info)

        can_draft = True
        draft_reason = "allowed"
        try:
            engine.require_draft_allowed(
                chat_id=int(info["chat_id"]),
                username=info.get("username"),
                chat_type=str(info.get("chat_type") or ""),
                archived=bool(info.get("archived", False)),
                folder_names=info.get("folders") or [],
                is_self=bool(info.get("is_self", False)),
            )
        except PolicyViolationError as exc:
            can_draft = False
            draft_reason = str(exc)

        can_send = True
        send_reason = "allowed"
        try:
            engine.require_send_allowed(
                chat_id=int(info["chat_id"]),
                username=info.get("username"),
                chat_type=str(info.get("chat_type") or ""),
                archived=bool(info.get("archived", False)),
                folder_names=info.get("folders") or [],
                is_self=bool(info.get("is_self", False)),
            )
        except PolicyViolationError as exc:
            can_send = False
            send_reason = str(exc)

        return {
            "ok": True,
            "chat": info,
            "policy_access": {
                "mode": engine.policy.mode.value,
                "read": True,
                "draft": can_draft,
                "draft_reason": draft_reason,
                "send": can_send,
                "send_reason": send_reason,
            },
        }

    async def list_forum_topics(
        self,
        chat: str | int,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=100)
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        if not chat_meta.get("is_forum") and str(chat_meta.get("chat_type") or "").casefold() != "forum":
            raise TelegramMCPError(
                f"Chat '{chat_meta.get('title')}' ({chat_meta['chat_id']}) is not a forum.",
                error_type="not_a_forum",
                remediation="Use `telegram_get_messages` directly for non-forum chats.",
            )
        topics = await self.backend.list_forum_topics(
            int(chat_meta["chat_id"]),
            query=query,
            limit=bounded_limit,
        )
        return {
            "ok": True,
            "chat": chat_meta,
            "returned": len(topics),
            "topics": topics,
        }

    async def get_unread_summary(
        self,
        folder: str | None = None,
        max_chats: int = 15,
        messages_per_chat: int = 8,
        include_bots: bool = False,
    ) -> dict[str, Any]:
        engine = self._current_policy_engine()
        bounded_chats = _clamp_limit(max_chats, maximum=50, name="max_chats")
        bounded_msgs = _clamp_limit(messages_per_chat, maximum=50, name="messages_per_chat")
        dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)

        unread: list[dict[str, Any]] = []
        folder_norm = folder.strip().casefold() if isinstance(folder, str) and folder.strip() else None

        for dlg in dialogs:
            if not self._is_chat_meta_allowed(engine, dlg)[0]:
                continue
            if not include_bots and str(dlg.get("chat_type") or "").casefold() == "bot":
                continue
            if folder_norm is not None and not any(
                str(f).strip().casefold() == folder_norm for f in dlg.get("folders", [])
            ):
                continue
            if (int(dlg.get("unread_count", 0) or 0) > 0) or (
                int(dlg.get("unread_mentions_count", 0) or 0) > 0
            ):
                unread.append(dlg)

        unread_chats_total = len(unread)
        total_unread_messages = sum(int(d.get("unread_count", 0) or 0) for d in unread)

        unread.sort(
            key=lambda d: (
                bool(d.get("pinned", False)),
                str(d.get("last_message_date_utc") or ""),
                int(d.get("unread_count", 0) or 0),
            ),
            reverse=True,
        )

        selected = unread[:bounded_chats]
        digest_chats: list[dict[str, Any]] = []
        eff_max_chars = engine.policy.default_max_chars

        for dlg in selected:
            cid = int(dlg["chat_id"])
            msgs = await self.backend.get_messages(
                cid,
                limit=bounded_msgs,
                max_chars=eff_max_chars,
            )
            msgs = [_enforce_msg_max_chars(m, eff_max_chars) for m in msgs]
            digest_chats.append(
                {
                    "chat_id": cid,
                    "title": dlg.get("title"),
                    "username": dlg.get("username"),
                    "chat_type": dlg.get("chat_type"),
                    "folders": list(dlg.get("folders", [])),
                    "unread_count": int(dlg.get("unread_count", 0) or 0),
                    "unread_mentions_count": int(dlg.get("unread_mentions_count", 0) or 0),
                    "messages_returned": len(msgs),
                    "messages": msgs,
                }
            )

        return {
            "ok": True,
            "folder": folder,
            "unread_chats_total": unread_chats_total,
            "returned_chats": len(digest_chats),
            "total_unread_messages": total_unread_messages,
            "chats": digest_chats,
        }

    async def get_messages(
        self,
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
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=500)
        chat_meta = await self._resolve_allowed_chat(engine, chat)

        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)
        since_utc = _parse_iso_datetime(since, end_of_day=False)
        until_utc = _parse_iso_datetime(until, end_of_day=True)

        msgs = await self.backend.get_messages(
            int(chat_meta["chat_id"]),
            limit=bounded_limit,
            topic_id=topic_id,
            before_id=before_id,
            after_id=after_id,
            since_utc=since_utc,
            until_utc=until_utc,
            from_user=from_user,
            max_chars=eff_max_chars,
        )
        msgs = [_enforce_msg_max_chars(m, eff_max_chars) for m in msgs]
        if include_reply_previews and msgs:
            msgs = await self._enrich_reply_previews(int(chat_meta["chat_id"]), msgs)

        return {
            "ok": True,
            "chat": chat_meta,
            "returned": len(msgs),
            "messages": msgs,
        }

    async def get_message_context(
        self,
        chat: str | int,
        message_id: int,
        before: int = 5,
        after: int = 5,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id <= 0:
            raise ValueError("message_id must be a positive integer.")
        if before < 0 or after < 0:
            raise ValueError("before and after context counts cannot be negative.")

        engine = self._current_policy_engine()
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        cid = int(chat_meta["chat_id"])
        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)

        anchors = await self.backend.get_messages(cid, ids=[message_id], max_chars=eff_max_chars)
        if not anchors:
            raise EntityResolutionError(f"Message {message_id} not found in chat {cid}.")
        anchor = _enforce_msg_max_chars(anchors[0], eff_max_chars)

        topic_id = anchor.get("topic_id") if chat_meta.get("is_forum") else None
        combined_map: dict[int, dict[str, Any]] = {int(anchor["message_id"]): anchor}

        if before > 0:
            before_msgs = await self.backend.get_messages(
                cid,
                limit=min(before, 100),
                topic_id=topic_id,
                before_id=message_id,
                max_chars=eff_max_chars,
            )
            for item in before_msgs:
                combined_map[int(item["message_id"])] = _enforce_msg_max_chars(item, eff_max_chars)

        if after > 0:
            after_msgs = await self.backend.get_messages(
                cid,
                limit=min(after, 100),
                topic_id=topic_id,
                after_id=message_id,
                max_chars=eff_max_chars,
            )
            for item in after_msgs:
                combined_map[int(item["message_id"])] = _enforce_msg_max_chars(item, eff_max_chars)

        ordered = [combined_map[mid] for mid in sorted(combined_map)]
        await self._enrich_reply_previews(cid, ordered)

        return {
            "ok": True,
            "chat": chat_meta,
            "anchor_message_id": message_id,
            "returned": len(ordered),
            "messages": ordered,
        }

    async def get_message_thread(
        self,
        chat: str | int,
        message_id: int,
        limit: int = 50,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id <= 0:
            raise ValueError("message_id must be a positive integer.")

        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=200)
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        cid = int(chat_meta["chat_id"])
        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)

        linked_id = chat_meta.get("linked_chat_id")
        if linked_id is not None and int(linked_id) != cid:
            try:
                linked_meta = await self.backend.resolve_chat(int(linked_id))
            except TelegramMCPError as exc:
                raise PolicyViolationError(
                    f"Access to linked discussion chat {linked_id} denied: unable to verify policy metadata.",
                    details={"chat_id": int(linked_id)},
                ) from exc
            self._require_chat_meta_allowed(engine, linked_meta)

        def _check_disc_policy(disc_meta: dict[str, Any]) -> None:
            self._require_chat_meta_allowed(engine, disc_meta)

        thread_kwargs: dict[str, Any] = {
            "limit": bounded_limit,
            "max_chars": eff_max_chars,
        }
        if "chat_policy_checker" in inspect.signature(self.backend.get_message_thread).parameters:
            thread_kwargs["chat_policy_checker"] = _check_disc_policy

        thread = await self.backend.get_message_thread(
            cid,
            message_id,
            **thread_kwargs,
        )

        thread_chat_id = int(thread.get("thread_chat_id") or cid)
        if thread_chat_id != cid:
            try:
                disc_meta = await self.backend.resolve_chat(thread_chat_id)
            except TelegramMCPError as exc:
                raise PolicyViolationError(
                    f"Access to linked discussion chat {thread_chat_id} denied: unable to verify policy metadata.",
                    details={"chat_id": thread_chat_id},
                ) from exc
            self._require_chat_meta_allowed(engine, disc_meta)

        root_msg = _enforce_msg_max_chars(thread["root_message"], eff_max_chars)
        thread_msgs = [
            _enforce_msg_max_chars(m, eff_max_chars)
            for m in (thread.get("messages") or [])
        ]

        return {
            "ok": True,
            "chat": chat_meta,
            "thread_chat_id": thread_chat_id,
            "root_message": root_msg,
            "messages": thread_msgs,
            "total_returned": len(thread_msgs),
        }

    async def get_message_by_link(
        self,
        url: str,
        context_before: int = 2,
        context_after: int = 2,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        if context_before < 0 or context_after < 0:
            raise ValueError("context_before and context_after cannot be negative.")

        engine = self._current_policy_engine()
        parsed = parse_telegram_link(url)
        if parsed.message_id is None:
            raise ValueError("Telegram link does not contain a message ID.")

        target_chat: str | int = (
            parsed.chat_id if parsed.chat_id is not None else f"@{parsed.username}"
        )
        chat_meta = await self.backend.resolve_chat(target_chat)
        self._require_chat_meta_allowed(engine, chat_meta)
        cid = int(chat_meta["chat_id"])
        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)

        anchors = await self.backend.get_messages(
            cid,
            ids=[parsed.message_id],
            max_chars=eff_max_chars,
        )
        if not anchors:
            raise EntityResolutionError(f"Message {parsed.message_id} not found in chat {cid}.")
        target_msg = _enforce_msg_max_chars(anchors[0], eff_max_chars)

        if parsed.comment_id is not None:
            thread = await self.get_message_thread(
                cid,
                parsed.message_id,
                limit=50,
                max_chars=eff_max_chars,
            )
            comment_msg = next(
                (m for m in thread["messages"] if int(m["message_id"]) == parsed.comment_id),
                None,
            )
            return {
                "ok": True,
                "link": url,
                "parsed": {
                    "kind": parsed.kind,
                    "chat_id": cid,
                    "message_id": parsed.message_id,
                    "topic_id": parsed.topic_id,
                    "comment_id": parsed.comment_id,
                },
                "chat": chat_meta,
                "message": target_msg,
                "comment_message": comment_msg,
                "context": thread["messages"],
            }

        topic_id = parsed.topic_id or target_msg.get("topic_id")
        if not chat_meta.get("is_forum"):
            topic_id = parsed.topic_id

        combined_map: dict[int, dict[str, Any]] = {int(target_msg["message_id"]): target_msg}
        if context_before > 0:
            before_msgs = await self.backend.get_messages(
                cid,
                limit=min(context_before, 50),
                topic_id=topic_id,
                before_id=parsed.message_id,
                max_chars=eff_max_chars,
            )
            for item in before_msgs:
                combined_map[int(item["message_id"])] = _enforce_msg_max_chars(item, eff_max_chars)

        if context_after > 0:
            after_msgs = await self.backend.get_messages(
                cid,
                limit=min(context_after, 50),
                topic_id=topic_id,
                after_id=parsed.message_id,
                max_chars=eff_max_chars,
            )
            for item in after_msgs:
                combined_map[int(item["message_id"])] = _enforce_msg_max_chars(item, eff_max_chars)

        ordered = [combined_map[mid] for mid in sorted(combined_map)]
        await self._enrich_reply_previews(cid, ordered)

        return {
            "ok": True,
            "link": url,
            "parsed": {
                "kind": parsed.kind,
                "chat_id": cid,
                "message_id": parsed.message_id,
                "topic_id": parsed.topic_id,
                "comment_id": parsed.comment_id,
            },
            "chat": chat_meta,
            "message": target_msg,
            "context": ordered,
        }

    async def get_pinned_messages(
        self,
        chat: str | int,
        limit: int = 20,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=100)
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)

        msgs = await self.backend.get_messages(
            int(chat_meta["chat_id"]),
            limit=bounded_limit,
            pinned_only=True,
            max_chars=eff_max_chars,
        )
        msgs = [_enforce_msg_max_chars(m, eff_max_chars) for m in msgs]
        return {
            "ok": True,
            "chat": chat_meta,
            "returned": len(msgs),
            "messages": msgs,
        }

    async def list_participants(
        self,
        chat: str | int,
        query: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=200)
        chat_meta = await self._resolve_allowed_chat(engine, chat)

        participants = await self.backend.list_participants(
            int(chat_meta["chat_id"]),
            query=query,
            limit=bounded_limit,
        )
        return {
            "ok": True,
            "chat": chat_meta,
            "returned": len(participants),
            "participants": participants,
        }

    async def search_messages(
        self,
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
        if topic_id is not None and (isinstance(topic_id, bool) or not isinstance(topic_id, int) or topic_id <= 0):
            raise ValueError("topic_id must be a positive integer.")
        if topic_id is not None and chat is None:
            raise ValueError("topic_id requires a specific chat.")

        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=200)
        eff_max_chars = _resolve_max_chars(max_chars, engine.policy)
        since_utc = _parse_iso_datetime(since, end_of_day=False)
        until_utc = _parse_iso_datetime(until, end_of_day=True)
        query_clean = query.strip() if isinstance(query, str) else ""

        if chat is not None:
            if not query_clean and from_user is None:
                raise ValueError("Provide a search query or from_user filter.")
            chat_meta = await self._resolve_allowed_chat(engine, chat)
            msgs = await self.backend.get_messages(
                int(chat_meta["chat_id"]),
                limit=bounded_limit,
                topic_id=topic_id,
                since_utc=since_utc,
                until_utc=until_utc,
                from_user=from_user,
                search=query_clean or None,
                max_chars=eff_max_chars,
            )
            msgs = [_enforce_msg_max_chars(m, eff_max_chars) for m in msgs]
            payload: dict[str, Any] = {
                "ok": True,
                "scope": "chat",
                "query": query_clean,
                "chat": chat_meta,
                "returned": len(msgs),
                "messages": msgs,
            }
            if topic_id is not None:
                payload["topic_id"] = topic_id
            return payload

        if not query_clean:
            raise ValueError("Search query cannot be empty for folder or global search.")

        dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
        dialogs_by_id = {int(d["chat_id"]): d for d in dialogs}

        if folder is not None and folder.strip():
            folder_norm = folder.strip().casefold()
            folder_chats = [
                d
                for d in dialogs
                if self._is_chat_meta_allowed(engine, d)[0]
                and any(str(f).strip().casefold() == folder_norm for f in d.get("folders", []))
            ][:25]

            per_chat_limit = min(bounded_limit, 20)
            merged: list[dict[str, Any]] = []
            for dlg in folder_chats:
                hits = await self.backend.get_messages(
                    int(dlg["chat_id"]),
                    limit=per_chat_limit,
                    since_utc=since_utc,
                    until_utc=until_utc,
                    from_user=from_user,
                    search=query_clean,
                    max_chars=eff_max_chars,
                )
                merged.extend(_enforce_msg_max_chars(h, eff_max_chars) for h in hits)

            merged.sort(
                key=lambda m: (str(m.get("date_utc") or ""), int(m.get("message_id") or 0)),
                reverse=True,
            )
            sliced = merged[:bounded_limit]
            return {
                "ok": True,
                "scope": "folder",
                "folder": folder,
                "query": query_clean,
                "searched_chats": len(folder_chats),
                "returned": len(sliced),
                "messages": sliced,
            }

        # Global search — fetch extra candidates then strictly post-filter against PolicyEngine
        raw_hits = await self.backend.search_global_messages(
            query_clean,
            limit=min(max(bounded_limit * 3, 60), 200),
            since_utc=since_utc,
            until_utc=until_utc,
            max_chars=eff_max_chars,
        )
        visible_hits: list[dict[str, Any]] = []
        filtered_out = 0
        for hit in raw_hits:
            cid = int(hit["chat_id"])
            meta = dialogs_by_id.get(cid)
            if meta is None or not self._is_chat_meta_allowed(engine, meta)[0]:
                filtered_out += 1
                continue
            if from_user is not None and not _matches_sender_filter(hit, from_user):
                continue
            visible_hits.append(_enforce_msg_max_chars(hit, eff_max_chars))
            if len(visible_hits) >= bounded_limit:
                break

        return {
            "ok": True,
            "scope": "global",
            "query": query_clean,
            "filtered_out": filtered_out,
            "returned": len(visible_hits),
            "messages": visible_hits,
        }

    async def sync_index(
        self,
        chat: str | int | None = None,
        folder: str | None = None,
        days: int = 14,
        limit_per_chat: int = 500,
        max_chats: int = 30,
    ) -> dict[str, Any]:
        if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
            raise ValueError("days must be a positive integer.")
        bounded_per_chat = _clamp_limit(limit_per_chat, maximum=2000, name="limit_per_chat")
        bounded_chats = _clamp_limit(max_chats, maximum=100, name="max_chats")

        engine = self._current_policy_engine()
        if chat is not None:
            chat_meta = await self._resolve_allowed_chat(engine, chat)
            targets = [chat_meta]
        else:
            dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
            targets = [d for d in dialogs if self._is_chat_meta_allowed(engine, d)[0]]
            if folder is not None and folder.strip():
                folder_norm = folder.strip().casefold()
                targets = [
                    d
                    for d in targets
                    if any(str(f).strip().casefold() == folder_norm for f in d.get("folders", []))
                ]
            targets.sort(key=lambda d: str(d.get("last_message_date_utc") or ""), reverse=True)
            targets = targets[:bounded_chats]

        since_utc = datetime.now(UTC) - timedelta(days=days)
        index_max_chars = max(engine.policy.default_max_chars, 4000)

        breakdown: list[dict[str, Any]] = []
        total_indexed = 0

        for target in targets:
            cid = int(target["chat_id"])
            self.index_db.upsert_chat(target)
            state = self.index_db.get_sync_state(cid)
            high_water = state.get("high_water_msg_id") if isinstance(state, dict) else None
            low_water = state.get("low_water_msg_id") if isinstance(state, dict) else None

            if high_water:
                msgs = await self.backend.get_messages(
                    cid,
                    limit=bounded_per_chat,
                    after_id=int(high_water),
                    since_utc=since_utc,
                    max_chars=index_max_chars,
                )
            else:
                msgs = await self.backend.get_messages(
                    cid,
                    limit=bounded_per_chat,
                    since_utc=since_utc,
                    max_chars=index_max_chars,
                )

            if msgs:
                upserted = self.index_db.upsert_messages(cid, msgs)
                added = int(upserted) if isinstance(upserted, int) else len(msgs)
                msg_ids = [int(m["message_id"]) for m in msgs]
                new_high = max([int(high_water), *msg_ids]) if high_water else max(msg_ids)
                new_low = min([int(low_water), *msg_ids]) if low_water else min(msg_ids)
                self.index_db.update_sync_state(
                    cid,
                    high_water_msg_id=new_high,
                    low_water_msg_id=new_low,
                    added_count=added,
                )
            else:
                added = 0
                self.index_db.update_sync_state(
                    cid,
                    high_water_msg_id=high_water,
                    low_water_msg_id=low_water,
                    added_count=0,
                )

            total_indexed += added
            breakdown.append(
                {
                    "chat_id": cid,
                    "title": target.get("title"),
                    "messages_fetched": len(msgs),
                    "messages_indexed": added,
                    "incremental_from_msg_id": high_water,
                }
            )

        return {
            "ok": True,
            "days": days,
            "chats_synced": len(breakdown),
            "messages_indexed": total_indexed,
            "chats": breakdown,
        }

    def _call_index_search(
        self,
        *,
        query: str,
        chat_ids: list[int] | None,
        folder: str | None,
        from_user: str | None,
        since: str | None,
        until: str | None,
        has_media: bool | None,
        has_links: bool | None,
        limit: int,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sig = inspect.signature(self.index_db.search)
        params = sig.parameters
        kwargs: dict[str, Any] = {}
        if "chat_ids" in params:
            kwargs["chat_ids"] = chat_ids
        elif "chat_id" in params:
            kwargs["chat_id"] = chat_ids[0] if chat_ids else None
        if "folder" in params:
            kwargs["folder"] = folder
        if "from_user" in params:
            kwargs["from_user"] = from_user
        if "since" in params:
            kwargs["since"] = since
        elif "since_utc" in params:
            kwargs["since_utc"] = to_utc_iso(_parse_iso_datetime(since, end_of_day=False))
        if "until" in params:
            kwargs["until"] = until
        elif "until_utc" in params:
            kwargs["until_utc"] = to_utc_iso(_parse_iso_datetime(until, end_of_day=True))
        if "has_media" in params:
            kwargs["has_media"] = has_media
        if "has_links" in params:
            kwargs["has_links"] = has_links
        if "limit" in params:
            kwargs["limit"] = limit
        if "offset" in params and offset > 0:
            kwargs["offset"] = offset
        return self.index_db.search(query, **kwargs)

    async def _live_dialogs_map_best_effort(self) -> dict[int, dict[str, Any]]:
        try:
            dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
            return {int(d["chat_id"]): d for d in dialogs}
        except NotAuthenticatedError:
            return {}

    async def search_index(
        self,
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
        engine = self._current_policy_engine()
        bounded_limit = _clamp_limit(limit, maximum=200)

        # Validate date strings early
        since_dt = _parse_iso_datetime(since, end_of_day=False)
        until_dt = _parse_iso_datetime(until, end_of_day=True)
        since_arg = since if since is None or _DATE_ONLY_RE.fullmatch(since.strip()) else to_utc_iso(since_dt)
        until_arg = until if until is None or _DATE_ONLY_RE.fullmatch(until.strip()) else to_utc_iso(until_dt)

        chat_ids: list[int] | None = None
        live_dialogs: dict[int, dict[str, Any]] = {}
        if chat is not None:
            chat_meta = await self._resolve_allowed_chat(engine, chat)
            cid = int(chat_meta["chat_id"])
            chat_ids = [cid]
            live_dialogs[cid] = chat_meta
        else:
            live_dialogs = await self._live_dialogs_map_best_effort()

        has_any_filter = any(
            (
                bool(query and query.strip()),
                chat_ids is not None,
                bool(folder and folder.strip()),
                bool(from_user and str(from_user).strip()),
                since_arg is not None,
                until_arg is not None,
                has_media is not None,
                has_links is not None,
            )
        )
        if not has_any_filter:
            raise ValueError("Provide a search query or at least one filter (chat, folder, from_user, since, until, has_media, has_links).")

        visible_hits: list[dict[str, Any]] = []
        filtered_out = 0
        folder_norm = folder.strip().casefold() if isinstance(folder, str) and folder.strip() else None
        supports_offset = "offset" in inspect.signature(self.index_db.search).parameters
        batch_size = min(max(bounded_limit * 4, 100), 250)
        max_scan = 1250 if supports_offset else batch_size
        offset = 0

        while len(visible_hits) < bounded_limit and offset < max_scan:
            raw_hits = self._call_index_search(
                query=query,
                chat_ids=chat_ids,
                folder=folder,
                from_user=str(from_user) if from_user is not None else None,
                since=since_arg,
                until=until_arg,
                has_media=has_media,
                has_links=has_links,
                limit=batch_size,
                offset=offset,
            )
            if not raw_hits:
                break

            for hit in raw_hits:
                cid = int(hit["chat_id"])
                meta = live_dialogs.get(cid) or hit
                if not self._is_chat_meta_allowed(engine, meta)[0]:
                    filtered_out += 1
                    continue
                if folder_norm is not None and cid in live_dialogs:
                    live_folders = [str(f).strip().casefold() for f in live_dialogs[cid].get("folders", [])]
                    if folder_norm not in live_folders:
                        filtered_out += 1
                        continue
                visible_hits.append(hit)
                if len(visible_hits) >= bounded_limit:
                    break

            if not supports_offset or len(raw_hits) < batch_size:
                break
            offset += batch_size

        return {
            "ok": True,
            "query": query,
            "filtered_out": filtered_out,
            "returned": len(visible_hits),
            "hits": visible_hits,
        }

    async def index_stats(self) -> dict[str, Any]:
        engine = self._current_policy_engine()
        raw_stats = self.index_db.stats()
        live_dialogs = await self._live_dialogs_map_best_effort()

        raw_chats = raw_stats.get("chats")
        if not isinstance(raw_chats, list):
            return {"ok": True, **raw_stats}

        visible_chats: list[dict[str, Any]] = []
        for chat_entry in raw_chats:
            cid = int(chat_entry["chat_id"])
            meta = live_dialogs.get(cid) or chat_entry
            if self._is_chat_meta_allowed(engine, meta)[0]:
                visible_chats.append(chat_entry)

        visible_messages = sum(int(c.get("message_count", 0) or 0) for c in visible_chats)
        return {
            "ok": True,
            "db_path": raw_stats.get("db_path"),
            "db_size_bytes": raw_stats.get("db_size_bytes", 0),
            "total_chats": len(visible_chats),
            "total_messages": visible_messages,
            "oldest_date_utc": raw_stats.get("oldest_date_utc"),
            "newest_date_utc": raw_stats.get("newest_date_utc"),
            "chats": visible_chats,
        }

    async def download_media(
        self,
        chat: str | int,
        message_id: int,
        output_path: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id <= 0:
            raise ValueError("message_id must be a positive integer.")

        engine = self._current_policy_engine()
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        cid = int(chat_meta["chat_id"])

        msgs = await self.backend.get_messages(cid, ids=[message_id], max_chars=500)
        if not msgs:
            raise EntityResolutionError(f"Message {message_id} not found in chat {cid}.")
        msg = msgs[0]
        media = msg.get("media")
        if not isinstance(media, dict):
            raise TelegramMCPError(
                f"Message {message_id} has no downloadable media attachment.",
                error_type="no_media",
            )
        media_type = str(media.get("type") or "").casefold()
        if media.get("downloadable") is False or (
            media_type in {"poll", "webpage"} and media.get("downloadable") is not True
        ):
            raise TelegramMCPError(
                f"Message {message_id} ({media_type or 'attachment'}) is not a downloadable media file.",
                error_type="no_media",
            )

        engine.validate_media_size(media.get("size_bytes"))
        default_name = str(media.get("filename") or f"msg_{abs(cid)}_{message_id}.bin")
        target_path = engine.validate_download_path(output_path, default_name, self.downloads_dir)
        max_bytes = engine.policy.max_media_download_mb * 1024 * 1024

        res = await self.backend.download_media(
            cid,
            message_id,
            target_path,
            max_bytes=max_bytes,
        )
        return {
            "ok": True,
            "chat_id": cid,
            "message_id": message_id,
            "path": str(res.get("path", target_path)),
            "size_bytes": res.get("size_bytes"),
            "mime_type": res.get("mime_type") or media.get("mime_type"),
            "media_type": res.get("media_type") or media.get("type"),
            "sha256": res.get("sha256"),
        }

    async def list_drafts(self) -> dict[str, Any]:
        engine = self._current_policy_engine()
        raw_drafts = await self.backend.list_drafts()
        dialogs = await self.backend.list_dialogs(limit=None, include_archived=True)
        dialogs_by_id = {int(d["chat_id"]): d for d in dialogs}

        visible: list[dict[str, Any]] = []
        filtered_out = 0
        for draft in raw_drafts:
            cid = int(draft["chat_id"])
            meta = dialogs_by_id.get(cid)
            if meta is None:
                if draft.get("chat_type"):
                    meta = {
                        **draft,
                        "username": draft.get("username") or draft.get("chat_username"),
                    }
                else:
                    meta = None
            if meta is None or not self._is_chat_meta_allowed(engine, meta)[0]:
                filtered_out += 1
                continue
            visible.append(draft)

        return {
            "ok": True,
            "filtered_out": filtered_out,
            "returned": len(visible),
            "drafts": visible,
        }

    async def save_draft(
        self,
        chat: str | int,
        text: str = "",
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
        clear: bool = False,
    ) -> dict[str, Any]:
        if not clear and (not isinstance(text, str) or not text.strip()):
            raise ValueError("Draft text cannot be empty.")
        for label, val in (("reply_to_msg_id", reply_to_msg_id), ("topic_id", topic_id)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val <= 0):
                raise ValueError(f"{label} must be a positive integer.")

        engine = self._current_policy_engine()
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        engine.require_draft_allowed(
            chat_id=int(chat_meta["chat_id"]),
            username=chat_meta.get("username"),
            chat_type=str(chat_meta.get("chat_type") or ""),
            archived=bool(chat_meta.get("archived", False)),
            folder_names=chat_meta.get("folders") or [],
            is_self=bool(chat_meta.get("is_self", False)),
        )
        draft = await self.backend.save_draft(
            int(chat_meta["chat_id"]),
            "" if clear else text,
            reply_to_msg_id=reply_to_msg_id,
            topic_id=topic_id,
            link_preview=link_preview,
            clear=clear,
        )
        if clear:
            return {"ok": True, "cleared": True, "chat": chat_meta, "draft": None}
        return {"ok": True, "chat": chat_meta, "draft": draft}

    async def send_message(
        self,
        chat: str | int,
        text: str,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Message text cannot be empty.")
        for label, val in (("reply_to_msg_id", reply_to_msg_id), ("topic_id", topic_id)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val <= 0):
                raise ValueError(f"{label} must be a positive integer.")

        engine = self._current_policy_engine()
        chat_meta = await self._resolve_allowed_chat(engine, chat)
        engine.require_send_allowed(
            chat_id=int(chat_meta["chat_id"]),
            username=chat_meta.get("username"),
            chat_type=str(chat_meta.get("chat_type") or ""),
            archived=bool(chat_meta.get("archived", False)),
            folder_names=chat_meta.get("folders") or [],
            is_self=bool(chat_meta.get("is_self", False)),
        )
        sent = await self.backend.send_message(
            int(chat_meta["chat_id"]),
            text,
            reply_to_msg_id=reply_to_msg_id,
            topic_id=topic_id,
            link_preview=link_preview,
        )
        return {"ok": True, "chat": chat_meta, "message": sent}
