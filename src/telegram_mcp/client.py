"""MTProto Telethon backend and protocol abstraction for antigravity-telegram-mcp."""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import os
import re
import tempfile
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from telethon import TelegramClient, errors, utils
from telethon.tl import functions, types

from .config import (
    ConfigurationError,
    EntityResolutionError,
    NotAuthenticatedError,
    PolicyConfig,
    PolicyViolationError,
    RateLimitError,
    TelegramMCPError,
    load_credentials,
    load_policy,
)
from .formatting import (
    classify_entity_type,
    extract_plain_text,
    format_chat,
    format_draft,
    format_entity_name,
    format_message,
    format_topic,
    peer_to_marked_id,
)
from .links import parse_telegram_link
from .paths import enforce_secure_file, ensure_secure_dir, get_credentials_path, get_session_path

T = TypeVar("T")

_INT_ID_RE = re.compile(r"^-?\d+$")
_TG_LINK_HINT_RE = re.compile(r"(?:^|://)(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/", re.IGNORECASE)
_AUTH_ERRORS = (
    errors.AuthKeyUnregisteredError,
    errors.SessionRevokedError,
    errors.SessionExpiredError,
    errors.AuthKeyInvalidError,
    errors.AuthKeyDuplicatedError,
    errors.AuthKeyNotFound,
    errors.AuthKeyPermEmptyError,
)


@runtime_checkable
class TelegramBackend(Protocol):
    """Protocol implemented by MTProto backends and test doubles."""

    async def status_info(self) -> dict[str, Any]: ...

    async def list_folders(self) -> list[dict[str, Any]]: ...

    async def list_dialogs(
        self,
        *,
        limit: int | None = None,
        include_archived: bool = True,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]: ...

    async def resolve_chat(
        self,
        chat: str | int,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]: ...

    async def get_chat_info(self, chat: str | int) -> dict[str, Any]: ...

    async def list_forum_topics(
        self,
        chat_id: int,
        *,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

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
    ) -> list[dict[str, Any]]: ...

    async def get_message_thread(
        self,
        chat_id: int,
        message_id: int,
        *,
        limit: int = 50,
        max_chars: int = 2000,
    ) -> dict[str, Any]: ...

    async def search_global_messages(
        self,
        query: str,
        *,
        limit: int = 40,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        max_chars: int = 2000,
    ) -> list[dict[str, Any]]: ...

    async def list_participants(
        self,
        chat_id: int,
        *,
        query: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

    async def download_media(
        self,
        chat_id: int,
        message_id: int,
        target_path: Path,
        *,
        max_bytes: int,
    ) -> dict[str, Any]: ...

    async def list_drafts(self) -> list[dict[str, Any]]: ...

    async def save_draft(
        self,
        chat_id: int,
        text: str = "",
        *,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
        clear: bool = False,
    ) -> dict[str, Any]: ...

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
    ) -> dict[str, Any]: ...

    async def close(self) -> None: ...


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _session_file_for_base(session_path: Path) -> Path:
    if str(session_path).endswith(".session"):
        return session_path
    return Path(f"{session_path}.session")


def _safe_peer_id(peer: Any, me_id: int | None = None) -> int | None:
    if peer is None:
        return None
    if isinstance(peer, types.InputPeerSelf):
        return me_id
    try:
        return int(utils.get_peer_id(peer))
    except (TypeError, ValueError):
        return peer_to_marked_id(peer)


def _extract_peer_id_set(peers: Any, me_id: int | None = None) -> set[int]:
    out: set[int] = set()
    for peer in peers or ():
        pid = _safe_peer_id(peer, me_id=me_id)
        if pid is not None:
            out.add(pid)
    return out


def _is_dialog_muted(dialog: Any) -> bool:
    raw_dialog = getattr(dialog, "dialog", None)
    notify = getattr(raw_dialog, "notify_settings", None)
    if notify is None:
        return False
    if getattr(notify, "silent", False):
        return True
    mute_until = getattr(notify, "mute_until", None)
    if mute_until is None:
        return False
    if isinstance(mute_until, datetime):
        return _ensure_utc(mute_until) > datetime.now(UTC)  # type: ignore[operator]
    if isinstance(mute_until, int):
        return mute_until > int(time.time())
    return False


def _matches_folder(dialog: Any, chat_dict: dict[str, Any], folder: dict[str, Any]) -> bool:
    cid = int(chat_dict["chat_id"])
    if cid in folder["exclude_ids"]:
        return False
    if cid in folder["include_ids"]:
        return True

    flags = folder["flags"]
    if not any(
        (
            flags["contacts"],
            flags["non_contacts"],
            flags["groups"],
            flags["broadcasts"],
            flags["bots"],
        )
    ):
        return False

    entity = getattr(dialog, "entity", None)
    ctype = chat_dict.get("chat_type", "")
    matched = False
    if ctype == "bot":
        matched = flags["bots"]
    elif ctype == "dm":
        is_contact = bool(getattr(entity, "contact", False))
        matched = (is_contact and flags["contacts"]) or (not is_contact and flags["non_contacts"])
    elif ctype in {"basic_group", "supergroup", "forum", "group"}:
        matched = flags["groups"]
    elif ctype in {"channel", "broadcast"}:
        matched = flags["broadcasts"]

    if not matched:
        return False
    if flags["exclude_archived"] and chat_dict.get("archived"):
        return False
    if flags["exclude_read"] and not (
        chat_dict.get("unread_count", 0) or chat_dict.get("unread_mentions_count", 0)
    ):
        return False
    return not (flags["exclude_muted"] and _is_dialog_muted(dialog))


def _participant_role(participant: Any) -> str:
    if participant is None:
        return "user"
    name = type(participant).__name__.casefold()
    if "creator" in name:
        return "creator"
    if "admin" in name:
        return "admin"
    return "member"


def _message_sender_info(msg: Any, *, chat_id: int, chat_title: str | None) -> dict[str, Any] | None:
    sender = getattr(msg, "sender", None)
    if sender is not None:
        username = getattr(sender, "username", None)
        return {
            "id": getattr(msg, "sender_id", None) or getattr(sender, "id", None),
            "name": format_entity_name(sender),
            "username": username.lstrip("@") if username else None,
            "is_bot": bool(getattr(sender, "bot", False)),
        }
    sid = getattr(msg, "sender_id", None) or peer_to_marked_id(getattr(msg, "from_id", None))
    if sid is None and getattr(msg, "post", False):
        return {
            "id": chat_id,
            "name": chat_title or str(chat_id),
            "username": None,
            "is_bot": False,
        }
    return None


def _validate_optional_positive_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return int(value)


def _is_empty_service_message(msg: Any) -> bool:
    """Return True when a service action carries no text, media, or RichMessage body."""
    return getattr(msg, "action", None) is not None and not (
        getattr(msg, "message", None)
        or getattr(msg, "media", None)
        or getattr(msg, "rich_message", None)
    )


def _build_reply_to(
    reply_to_msg_id: int | None,
    topic_id: int | None,
    *,
    for_draft: bool = False,
) -> types.InputReplyToMessage | None:
    rmsg = _validate_optional_positive_int(reply_to_msg_id, "reply_to_msg_id")
    tid = _validate_optional_positive_int(topic_id, "topic_id")
    if rmsg is not None and tid is not None:
        return types.InputReplyToMessage(reply_to_msg_id=rmsg, top_msg_id=tid)
    if rmsg is not None:
        return types.InputReplyToMessage(reply_to_msg_id=rmsg)
    if tid is not None:
        return types.InputReplyToMessage(
            reply_to_msg_id=0 if for_draft else tid,
            top_msg_id=tid,
        )
    return None


class TelethonBackend:
    """Read-safe MTProto backend powered by Telethon. Never marks messages as read."""

    CACHE_TTL_SECONDS: float = 60.0

    def __init__(
        self,
        credentials_path: Path | None = None,
        session_path: Path | None = None,
        policy: PolicyConfig | None = None,
        policy_path: Path | None = None,
    ) -> None:
        self.credentials_path = credentials_path or get_credentials_path()
        self.session_path = session_path or get_session_path()
        self.session_file_path = _session_file_for_base(self.session_path)
        self.policy = policy or PolicyConfig()
        self.policy_path = policy_path

        self._connect_lock = asyncio.Lock()
        self._cache_lock = asyncio.Lock()
        self._client: TelegramClient | None = None
        self._me: Any = None
        self._me_id: int | None = None

        self._folders_cache: list[dict[str, Any]] | None = None
        self._folders_cached_at: float = 0.0
        self._dialogs_cache: list[dict[str, Any]] | None = None
        self._dialogs_cache_complete: bool = False
        self._dialogs_cache_includes_archived: bool = False
        self._dialogs_by_id: dict[int, dict[str, Any]] = {}
        self._entities_by_id: dict[int, Any] = {}
        self._dialogs_cached_at: float = 0.0

    def _enforce_session_permissions(self) -> None:
        enforce_secure_file(self.session_file_path)
        for suffix in ("-journal", "-wal", "-shm"):
            enforce_secure_file(Path(f"{self.session_file_path}{suffix}"))

    async def _ensure_connected(self) -> TelegramClient:
        async with self._connect_lock:
            if self._client is not None and self._client.is_connected() and self._me is not None:
                return self._client

            creds = load_credentials(self.credentials_path)
            if not self.session_file_path.exists():
                raise NotAuthenticatedError(
                    f"Telegram session file not found at {self.session_file_path}.",
                    remediation="Run `telegram-ctl login` in your terminal to sign in.",
                )

            ensure_secure_dir(self.session_file_path.parent)
            self._enforce_session_permissions()

            client = self._client
            if client is None:
                client = TelegramClient(
                    str(self.session_path),
                    creds.api_id,
                    creds.api_hash,
                    flood_sleep_threshold=0,
                )

            try:
                if not client.is_connected():
                    await client.connect()
                if not await client.is_user_authorized():
                    await client.disconnect()
                    raise NotAuthenticatedError(
                        "Telegram session is not authorized.",
                        remediation="Run `telegram-ctl login` in your terminal to authenticate.",
                    )
                me = await client.get_me()
                if me is None:
                    await client.disconnect()
                    raise NotAuthenticatedError(
                        "Unable to fetch authorized Telegram account.",
                        remediation="Re-run `telegram-ctl login` in your terminal.",
                    )
            except _AUTH_ERRORS as exc:
                self._client = None
                self._me = None
                self._me_id = None
                raise NotAuthenticatedError(
                    "Telegram session expired or was revoked.",
                    remediation="Re-run `telegram-ctl login` in your terminal.",
                ) from exc

            self._client = client
            self._me = me
            self._me_id = int(me.id)
            self._entities_by_id[self._me_id] = me
            self._enforce_session_permissions()
            return client

    def _current_flood_wait_auto_sleep(self) -> int:
        if self.policy_path is not None:
            try:
                return load_policy(self.policy_path).flood_wait_auto_sleep_sec
            except (ConfigurationError, OSError):
                return 0
        return self.policy.flood_wait_auto_sleep_sec if self.policy else 15

    async def _rpc(self, call_factory: Callable[[], Awaitable[T]]) -> T:
        auto_sleep = self._current_flood_wait_auto_sleep()
        attempts = 0
        while True:
            try:
                return await call_factory()
            except (errors.FloodWaitError, errors.FloodPremiumWaitError) as exc:
                wait_sec = int(getattr(exc, "seconds", 0) or 0)
                if wait_sec <= auto_sleep and attempts < 2:
                    attempts += 1
                    await asyncio.sleep(max(wait_sec, 1) + 0.25)
                    continue
                raise RateLimitError(
                    f"Telegram rate limit hit (FloodWait {wait_sec}s > auto-sleep {auto_sleep}s).",
                    retry_after=wait_sec,
                ) from exc
            except _AUTH_ERRORS as exc:
                self._client = None
                self._me = None
                self._me_id = None
                raise NotAuthenticatedError(
                    "Telegram session is no longer valid.",
                    remediation="Re-run `telegram-ctl login` in your terminal.",
                ) from exc
            except errors.ChannelPrivateError as exc:
                raise TelegramMCPError(
                    "Cannot access private channel or supergroup.",
                    error_type="channel_private",
                    remediation="Ensure your account is a member and has not been banned.",
                ) from exc
            except errors.ChatAdminRequiredError as exc:
                raise TelegramMCPError(
                    "Telegram requires admin permissions for this operation.",
                    error_type="permission_denied",
                ) from exc
            except errors.UserNotParticipantError as exc:
                raise TelegramMCPError(
                    "Account is not a participant in this chat.",
                    error_type="not_participant",
                ) from exc
            except errors.TopicDeletedError as exc:
                raise EntityResolutionError("Forum topic has been deleted.") from exc

    async def close(self) -> None:
        async with self._connect_lock:
            if self._client is not None:
                try:
                    await self._client.disconnect()
                finally:
                    self._client = None
                    self._me = None
                    self._me_id = None
                    self._enforce_session_permissions()

    async def status_info(self) -> dict[str, Any]:
        try:
            load_credentials(self.credentials_path)
        except NotAuthenticatedError as exc:
            return {"configured": False, "authenticated": False, "me": None, "error": str(exc)}
        except ConfigurationError as exc:
            return {"configured": True, "authenticated": False, "me": None, "error": str(exc)}

        if not self.session_file_path.exists():
            return {
                "configured": True,
                "authenticated": False,
                "me": None,
                "error": f"Telegram session file not found at {self.session_file_path}.",
            }

        try:
            await self._ensure_connected()
        except (TelegramMCPError, OSError) as exc:
            return {"configured": True, "authenticated": False, "me": None, "error": str(exc)}

        me = self._me
        me_dict = {
            "id": int(me.id),
            "name": format_entity_name(me),
            "first_name": getattr(me, "first_name", None),
            "last_name": getattr(me, "last_name", None),
            "username": getattr(me, "username", None),
            "is_bot": bool(getattr(me, "bot", False)),
        }
        return {"configured": True, "authenticated": True, "me": me_dict, "error": None}

    async def _get_folders_internal(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        client = await self._ensure_connected()
        async with self._cache_lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._folders_cache is not None
                and (now - self._folders_cached_at) < self.CACHE_TTL_SECONDS
            ):
                return self._folders_cache

            resp = await self._rpc(lambda: client(functions.messages.GetDialogFiltersRequest()))
            raw_filters = getattr(resp, "filters", resp)
            if not isinstance(raw_filters, list):
                raw_filters = list(raw_filters or [])

            parsed: list[dict[str, Any]] = []
            for item in raw_filters:
                if isinstance(item, types.DialogFilterDefault) or type(item).__name__ == "DialogFilterDefault":
                    continue
                title = extract_plain_text(getattr(item, "title", ""))
                pinned_ids = _extract_peer_id_set(getattr(item, "pinned_peers", ()), me_id=self._me_id)
                include_ids = _extract_peer_id_set(getattr(item, "include_peers", ()), me_id=self._me_id) | pinned_ids
                exclude_ids = _extract_peer_id_set(getattr(item, "exclude_peers", ()), me_id=self._me_id)
                parsed.append(
                    {
                        "id": int(getattr(item, "id", 0)),
                        "title": title,
                        "emoticon": getattr(item, "emoticon", None),
                        "is_chatlist": isinstance(item, types.DialogFilterChatlist)
                        or type(item).__name__ == "DialogFilterChatlist",
                        "include_ids": include_ids,
                        "exclude_ids": exclude_ids,
                        "flags": {
                            "contacts": bool(getattr(item, "contacts", False)),
                            "non_contacts": bool(getattr(item, "non_contacts", False)),
                            "groups": bool(getattr(item, "groups", False)),
                            "broadcasts": bool(getattr(item, "broadcasts", False)),
                            "bots": bool(getattr(item, "bots", False)),
                            "exclude_muted": bool(getattr(item, "exclude_muted", False)),
                            "exclude_read": bool(getattr(item, "exclude_read", False)),
                            "exclude_archived": bool(getattr(item, "exclude_archived", False)),
                        },
                    }
                )

            self._folders_cache = parsed
            self._folders_cached_at = time.monotonic()
            return parsed

    async def list_folders(self) -> list[dict[str, Any]]:
        internal = await self._get_folders_internal()
        return [
            {
                "id": f["id"],
                "title": f["title"],
                "emoticon": f["emoticon"],
                "is_chatlist": f["is_chatlist"],
                "include_peer_ids": sorted(f["include_ids"]),
                "exclude_peer_ids": sorted(f["exclude_ids"]),
                "flags": dict(f["flags"]),
            }
            for f in internal
        ]

    def _format_entity_as_chat(
        self,
        entity: Any,
        *,
        folders: list[str] | None = None,
        archived: bool = False,
    ) -> dict[str, Any]:
        cid = _safe_peer_id(entity, me_id=self._me_id)
        if cid is None:
            cid = int(getattr(entity, "id", 0))
        ctype = classify_entity_type(entity)
        username = getattr(entity, "username", None)
        return {
            "chat_id": int(cid),
            "title": format_entity_name(entity),
            "username": username.lstrip("@") if username else None,
            "chat_type": ctype,
            "is_forum": bool(getattr(entity, "forum", False) or ctype == "forum"),
            "unread_count": 0,
            "unread_mentions_count": 0,
            "archived": archived,
            "pinned": False,
            "folders": list(folders or []),
            "last_message_date_utc": None,
            "is_self": bool(self._me_id is not None and int(cid) == self._me_id),
        }

    async def list_dialogs(
        self,
        *,
        limit: int | None = None,
        include_archived: bool = True,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        client = await self._ensure_connected()
        folders = await self._get_folders_internal(force_refresh=force_refresh)

        async with self._cache_lock:
            now = time.monotonic()
            cache_fresh = (
                not force_refresh
                and self._dialogs_cache is not None
                and (now - self._dialogs_cached_at) < self.CACHE_TTL_SECONDS
            )
            if cache_fresh and self._dialogs_cache is not None:
                can_serve = self._dialogs_cache_complete or (
                    limit is not None
                    and len(self._dialogs_cache) >= limit
                    and (not include_archived or self._dialogs_cache_includes_archived)
                )
                if can_serve:
                    filtered = [
                        dict(d)
                        for d in self._dialogs_cache
                        if include_archived or not d.get("archived")
                    ]
                    return filtered[:limit] if limit is not None else filtered

            # When limit is None, fetch all dialogs (archived=None includes regular + archived)
            # so cache serves all subsequent lookups without hiding archived status.
            archived_arg = None if (limit is None or include_archived) else False

            async def _fetch_dialogs() -> list[Any]:
                items: list[Any] = []
                async for dlg in client.iter_dialogs(
                    limit=limit,
                    ignore_migrated=True,
                    archived=archived_arg,
                ):
                    items.append(dlg)
                return items

            raw_dialogs = await self._rpc(_fetch_dialogs)
            formatted: list[dict[str, Any]] = []
            for dlg in raw_dialogs:
                chat_dict = format_chat(dlg)
                folder_names = [
                    f["title"]
                    for f in folders
                    if f["title"] and _matches_folder(dlg, chat_dict, f)
                ]
                chat_dict["folders"] = folder_names
                cid = int(chat_dict["chat_id"])
                chat_dict["is_self"] = bool(self._me_id is not None and cid == self._me_id)
                formatted.append(chat_dict)
                self._dialogs_by_id[cid] = dict(chat_dict)
                entity = getattr(dlg, "entity", None)
                if entity is not None:
                    self._entities_by_id[cid] = entity

            self._dialogs_cache = formatted
            self._dialogs_cache_complete = limit is None and archived_arg is None
            self._dialogs_cache_includes_archived = archived_arg is None
            self._dialogs_cached_at = time.monotonic()

            visible = [
                dict(d)
                for d in formatted
                if include_archived or not d.get("archived")
            ]
            return visible[:limit] if limit is not None else visible

    async def _get_entity_for_chat_id(self, chat_id: int) -> Any:
        client = await self._ensure_connected()
        cached = self._entities_by_id.get(int(chat_id))
        if cached is not None:
            return cached
        try:
            entity = await self._rpc(lambda: client.get_entity(int(chat_id)))
        except (ValueError, TypeError, errors.PeerIdInvalidError, errors.ChannelInvalidError) as exc:
            raise EntityResolutionError(f"Could not resolve Telegram entity for chat {chat_id}.") from exc
        if entity is not None:
            self._entities_by_id[int(chat_id)] = entity
        return entity

    async def resolve_chat(
        self,
        chat: str | int,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        client = await self._ensure_connected()
        if chat is None or (isinstance(chat, str) and not chat.strip()):
            raise EntityResolutionError("Chat identifier cannot be empty.")

        target: str | int = chat.strip() if isinstance(chat, str) else chat
        allow_direct_username_lookup = False

        if isinstance(target, str) and _TG_LINK_HINT_RE.search(target):
            try:
                parsed = parse_telegram_link(target)
            except ValueError as exc:
                raise EntityResolutionError(f"Invalid Telegram chat link: {exc}") from exc
            if parsed.chat_id is not None:
                target = parsed.chat_id
            elif parsed.username:
                target = f"@{parsed.username}"
                allow_direct_username_lookup = True
            else:
                raise EntityResolutionError(f"Unable to extract chat from Telegram link: {chat!r}")

        if isinstance(target, str) and target.casefold() in {"me", "self"}:
            dialogs = await self.list_dialogs(limit=None, include_archived=True, force_refresh=force_refresh)
            for dlg in dialogs:
                if dlg.get("is_self"):
                    return dlg
            return self._format_entity_as_chat(self._me)

        # Numeric ID
        if isinstance(target, int) or (isinstance(target, str) and _INT_ID_RE.fullmatch(target)):
            numeric_id = int(target)
            dialogs = await self.list_dialogs(limit=None, include_archived=True, force_refresh=force_refresh)
            for dlg in dialogs:
                if int(dlg["chat_id"]) == numeric_id:
                    return dlg

            entity = await self._get_entity_for_chat_id(numeric_id)
            chat_dict = self._format_entity_as_chat(entity)
            self._dialogs_by_id.setdefault(int(chat_dict["chat_id"]), dict(chat_dict))
            return chat_dict

        assert isinstance(target, str)
        cleaned = target.strip()
        if cleaned.startswith("@"):
            allow_direct_username_lookup = True

        dialogs = await self.list_dialogs(limit=None, include_archived=True, force_refresh=force_refresh)
        norm_user = cleaned.lstrip("@").casefold()

        # 1. Exact username match in cached dialogs
        for dlg in dialogs:
            u = (dlg.get("username") or "").lstrip("@").casefold()
            if u and u == norm_user:
                return dlg

        # 2. Exact case-insensitive title match (only if not explicitly prefixed with @)
        if not cleaned.startswith("@"):
            exact_title = [
                dlg
                for dlg in dialogs
                if (dlg.get("title") or "").strip().casefold() == cleaned.casefold()
            ]
            if len(exact_title) == 1:
                return exact_title[0]
            if len(exact_title) > 1:
                raise EntityResolutionError(
                    f"Multiple chats have the exact title {cleaned!r}. Specify chat_id or @username.",
                    candidates=[
                        {
                            "chat_id": d["chat_id"],
                            "title": d["title"],
                            "username": d.get("username"),
                            "chat_type": d["chat_type"],
                        }
                        for d in exact_title[:15]
                    ],
                )

            # 3. Unambiguous partial title substring match
            partial = [
                dlg
                for dlg in dialogs
                if cleaned.casefold() in (dlg.get("title") or "").casefold()
            ]
            if len(partial) == 1:
                return partial[0]
            if len(partial) > 1:
                raise EntityResolutionError(
                    f"Multiple chats match {cleaned!r}. Specify chat_id, exact title, or @username.",
                    candidates=[
                        {
                            "chat_id": d["chat_id"],
                            "title": d["title"],
                            "username": d.get("username"),
                            "chat_type": d["chat_type"],
                        }
                        for d in partial[:15]
                    ],
                )

        # 4. Direct @username fallback via Telethon
        if allow_direct_username_lookup:
            handle = cleaned if cleaned.startswith("@") else f"@{cleaned}"
            try:
                entity = await self._rpc(lambda: client.get_entity(handle))
            except (
                ValueError,
                TypeError,
                errors.UsernameInvalidError,
                errors.UsernameNotOccupiedError,
            ) as exc:
                raise EntityResolutionError(f"Could not find Telegram chat for {handle!r}.") from exc
            if entity is not None:
                cid = _safe_peer_id(entity, me_id=self._me_id)
                if cid is not None:
                    self._entities_by_id[int(cid)] = entity
                if cid is not None and int(cid) in self._dialogs_by_id:
                    return dict(self._dialogs_by_id[int(cid)])
                chat_dict = self._format_entity_as_chat(entity)
                return chat_dict

        raise EntityResolutionError(
            f"Chat {chat!r} was not found in your dialogs.",
            remediation="Pass a numeric chat_id, @username, t.me link, or run `telegram_list_chats` to discover exact titles.",
        )

    async def get_chat_info(self, chat: str | int) -> dict[str, Any]:
        client = await self._ensure_connected()
        base = await self.resolve_chat(chat)
        cid = int(base["chat_id"])
        entity = await self._get_entity_for_chat_id(cid)

        info = dict(base)
        info["permalink"] = f"https://t.me/{info['username']}" if info.get("username") else None
        info["verified"] = bool(getattr(entity, "verified", False))
        info["scam"] = bool(getattr(entity, "scam", False))
        info["fake"] = bool(getattr(entity, "fake", False))
        info["restricted"] = bool(getattr(entity, "restricted", False))

        try:
            if isinstance(entity, types.User):
                full = await self._rpc(
                    lambda: client(functions.users.GetFullUserRequest(utils.get_input_user(entity)))
                )
                full_user = getattr(full, "full_user", None)
                info["about"] = getattr(full_user, "about", None)
                info["common_chats_count"] = getattr(full_user, "common_chats_count", None)
                info["is_contact"] = bool(getattr(entity, "contact", False))
            elif isinstance(entity, types.Channel):
                full = await self._rpc(
                    lambda: client(functions.channels.GetFullChannelRequest(utils.get_input_channel(entity)))
                )
                full_chat = getattr(full, "full_chat", None)
                info["about"] = getattr(full_chat, "about", None)
                info["participants_count"] = getattr(full_chat, "participants_count", None)
                info["online_count"] = getattr(full_chat, "online_count", None)
                info["slowmode_seconds"] = getattr(full_chat, "slowmode_seconds", None)
                linked_id = getattr(full_chat, "linked_chat_id", None)
                if linked_id:
                    info["linked_chat_id"] = (
                        -(1_000_000_000_000 + abs(int(linked_id)))
                        if int(linked_id) > 0
                        else int(linked_id)
                    )
                else:
                    info["linked_chat_id"] = None
            elif isinstance(entity, types.Chat):
                full = await self._rpc(
                    lambda: client(functions.messages.GetFullChatRequest(abs(int(entity.id))))
                )
                full_chat = getattr(full, "full_chat", None)
                info["about"] = getattr(full_chat, "about", None)
                participants = getattr(getattr(full_chat, "participants", None), "participants", None)
                info["participants_count"] = len(participants) if participants is not None else getattr(
                    entity, "participants_count", None
                )
        except TelegramMCPError:
            raise
        except errors.RPCError:
            pass

        return info

    async def list_forum_topics(
        self,
        chat_id: int,
        *,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        if not getattr(entity, "forum", False):
            raise TelegramMCPError(
                f"Chat {chat_id} is not a forum supergroup.",
                error_type="not_a_forum",
                remediation="Use `telegram_get_messages` instead for non-forum chats.",
            )

        input_peer = utils.get_input_peer(entity)
        bounded_limit = max(1, min(int(limit), 100))
        res = await self._rpc(
            lambda: client(
                functions.messages.GetForumTopicsRequest(
                    peer=input_peer,
                    offset_date=None,
                    offset_id=0,
                    offset_topic=0,
                    limit=bounded_limit,
                    q=query.strip() if isinstance(query, str) and query.strip() else None,
                )
            )
        )
        topics = getattr(res, "topics", []) or []
        return [
            format_topic(t)
            for t in topics
            if type(t).__name__ != "ForumTopicDeleted"
        ]

    async def _resolve_from_user_filter(self, from_user: str | int | None) -> Any:
        if from_user is None:
            return None
        client = await self._ensure_connected()
        if isinstance(from_user, int):
            return int(from_user)
        raw = str(from_user).strip()
        if not raw:
            return None
        if raw.casefold() in {"me", "self"}:
            return "me"
        if _INT_ID_RE.fullmatch(raw):
            return int(raw)
        handle = raw if raw.startswith("@") else f"@{raw}"
        try:
            return await self._rpc(lambda: client.get_input_entity(handle))
        except (ValueError, TypeError, errors.RPCError) as exc:
            raise EntityResolutionError(f"Could not resolve user filter {from_user!r}.") from exc

    def _extract_fwd_sender_info(self, msg: Any) -> dict[str, Any] | None:
        fwd_from = getattr(msg, "fwd_from", None)
        if fwd_from is None:
            return None
        fwd_custom = getattr(msg, "forward", None)
        fwd_entity = getattr(fwd_custom, "chat", None) or getattr(fwd_custom, "sender", None)
        if fwd_entity is None:
            fwd_peer_id = peer_to_marked_id(getattr(fwd_from, "from_id", None))
            if fwd_peer_id is not None:
                fwd_entity = self._entities_by_id.get(int(fwd_peer_id))
        if fwd_entity is not None:
            return {
                "id": _safe_peer_id(fwd_entity, me_id=self._me_id),
                "name": format_entity_name(fwd_entity),
                "username": getattr(fwd_entity, "username", None),
            }
        return None

    def _format_raw_message(
        self,
        msg: Any,
        *,
        chat_id: int,
        chat_title: str | None,
        chat_username: str | None,
        max_chars: int,
    ) -> dict[str, Any]:
        return format_message(
            msg,
            chat_id=chat_id,
            chat_title=chat_title,
            chat_username=chat_username,
            sender_info=_message_sender_info(msg, chat_id=chat_id, chat_title=chat_title),
            fwd_sender_info=self._extract_fwd_sender_info(msg),
            max_chars=max_chars,
        )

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
        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        chat_meta = self._dialogs_by_id.get(int(chat_id))
        chat_title = chat_meta.get("title") if chat_meta else format_entity_name(entity)
        chat_username = chat_meta.get("username") if chat_meta else getattr(entity, "username", None)

        if ids is not None:
            if not ids:
                return []
            raw_msgs = await self._rpc(lambda: client.get_messages(entity, ids=list(ids)))
            if not isinstance(raw_msgs, list):
                raw_msgs = [raw_msgs]
            return [
                self._format_raw_message(
                    m,
                    chat_id=int(chat_id),
                    chat_title=chat_title,
                    chat_username=chat_username,
                    max_chars=max_chars,
                )
                for m in raw_msgs
                if m is not None and not isinstance(m, types.MessageEmpty)
            ]

        since_norm = _ensure_utc(since_utc)
        until_norm = _ensure_utc(until_utc)
        search_clean = search.strip() if isinstance(search, str) and search.strip() else None

        # Telethon's GetRepliesRequest (reply_to=topic_id) ignores search/filter/from_user,
        # so when combined with topic_id we filter locally across a slightly wider window.
        local_topic_filter = topic_id is not None and bool(search_clean or from_user is not None or pinned_only)
        resolved_from_user = await self._resolve_from_user_filter(from_user)
        target_from_id: int | None = None
        if local_topic_filter and resolved_from_user is not None:
            target_from_id = (
                self._me_id
                if resolved_from_user == "me"
                else await self._rpc(lambda: client.get_peer_id(resolved_from_user))
            )

        use_reverse = (
            after_id > 0
            and before_id <= 0
            and search_clean is None
            and not pinned_only
        )

        msg_filter = types.InputMessagesFilterPinned() if (pinned_only and not local_topic_filter) else None
        offset_id = before_id if before_id > 0 else 0
        offset_date = since_norm if use_reverse else until_norm
        if offset_id > 0:
            # Telethon gives offset_id precedence over offset_date; handle date filtering locally.
            offset_date = None

        fetch_cap = max(1, min(int(limit), 500))
        scan_limit = min(max(fetch_cap * 4, 200), 1000) if local_topic_filter else None

        async def _collect() -> list[dict[str, Any]]:
            collected: list[dict[str, Any]] = []
            iter_kwargs: dict[str, Any] = {
                "limit": scan_limit,
                "offset_id": offset_id,
                "min_id": after_id if after_id > 0 else 0,
                "max_id": before_id if (use_reverse and before_id > 0) else 0,
                "offset_date": offset_date,
                "reverse": use_reverse,
            }
            if topic_id is not None:
                iter_kwargs["reply_to"] = int(topic_id)
            else:
                if search_clean:
                    iter_kwargs["search"] = search_clean
                if msg_filter is not None:
                    iter_kwargs["filter"] = msg_filter
                if resolved_from_user is not None:
                    iter_kwargs["from_user"] = resolved_from_user

            async for msg in client.iter_messages(entity, **iter_kwargs):
                if _is_empty_service_message(msg):
                    continue

                msg_dt = _ensure_utc(getattr(msg, "date", None))
                if msg_dt is not None:
                    if use_reverse:
                        if until_norm is not None and msg_dt > until_norm:
                            break
                        if since_norm is not None and msg_dt < since_norm:
                            continue
                    else:
                        if until_norm is not None and msg_dt > until_norm:
                            continue
                        if since_norm is not None and msg_dt < since_norm:
                            break

                if local_topic_filter:
                    if pinned_only and not getattr(msg, "pinned", False):
                        continue
                    if target_from_id is not None and getattr(msg, "sender_id", None) != target_from_id:
                        continue
                    if search_clean:
                        needle = search_clean.casefold()
                        raw_msg_text = getattr(msg, "message", None) or ""
                        matched_text = needle in raw_msg_text.casefold()
                        if not matched_text and getattr(msg, "rich_message", None) is not None:
                            full_formatted = self._format_raw_message(
                                msg,
                                chat_id=int(chat_id),
                                chat_title=chat_title,
                                chat_username=chat_username,
                                max_chars=0,
                            )
                            matched_text = needle in (full_formatted.get("text") or "").casefold()
                        if not matched_text:
                            continue

                collected.append(
                    self._format_raw_message(
                        msg,
                        chat_id=int(chat_id),
                        chat_title=chat_title,
                        chat_username=chat_username,
                        max_chars=max_chars,
                    )
                )
                if len(collected) >= fetch_cap:
                    break
            return collected

        return await self._rpc(_collect)

    async def get_message_thread(
        self,
        chat_id: int,
        message_id: int,
        *,
        limit: int = 50,
        max_chars: int = 2000,
        chat_policy_checker: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        roots = await self.get_messages(chat_id, ids=[message_id], max_chars=max_chars)
        if not roots:
            raise EntityResolutionError(f"Message {message_id} not found in chat {chat_id}.")
        root_msg = roots[0]

        thread_chat_id = int(chat_id)
        thread_entity = entity
        thread_title = root_msg.get("chat_title")
        thread_username = getattr(entity, "username", None)
        reply_target_id = int(message_id)
        bounded_limit = max(1, min(int(limit), 200))
        is_broadcast = bool(getattr(entity, "broadcast", False)) and not bool(
            getattr(entity, "megagroup", False)
        )

        if is_broadcast:
            try:
                disc = await self._rpc(
                    lambda: client(
                        functions.messages.GetDiscussionMessageRequest(
                            peer=utils.get_input_peer(entity),
                            msg_id=int(message_id),
                        )
                    )
                )
            except (
                errors.MsgIdInvalidError,
                errors.ChatDiscussionUnallowedError,
                errors.PeerIdInvalidError,
            ):
                return {
                    "root_message": root_msg,
                    "thread_chat_id": thread_chat_id,
                    "messages": [],
                    "total_returned": 0,
                }

            raw_disc_messages = getattr(disc, "messages", None) or []
            valid_disc = [
                m for m in raw_disc_messages if m is not None and not isinstance(m, types.MessageEmpty)
            ]
            if not valid_disc:
                return {
                    "root_message": root_msg,
                    "thread_chat_id": thread_chat_id,
                    "messages": [],
                    "total_returned": 0,
                }
            disc_root = min(valid_disc, key=lambda m: int(getattr(m, "id", 0)))
            disc_peer_id = _safe_peer_id(getattr(disc_root, "peer_id", None), me_id=self._me_id)
            if disc_peer_id is not None:
                thread_chat_id = int(disc_peer_id)
            reply_target_id = int(getattr(disc_root, "id", message_id))

            chats_map = {
                _safe_peer_id(c, me_id=self._me_id): c
                for c in (getattr(disc, "chats", None) or [])
            }
            disc_entity = chats_map.get(thread_chat_id)
            if disc_entity is None and thread_chat_id != int(chat_id):
                disc_entity = await self._get_entity_for_chat_id(thread_chat_id)

            if thread_chat_id != int(chat_id) and chat_policy_checker is not None:
                cached_disc_meta = self._dialogs_by_id.get(thread_chat_id)
                if cached_disc_meta is not None:
                    disc_meta = dict(cached_disc_meta)
                elif disc_entity is not None:
                    disc_meta = self._format_entity_as_chat(disc_entity)
                else:
                    raise PolicyViolationError(
                        f"Access to linked discussion chat {thread_chat_id} denied: unable to verify policy metadata.",
                        details={"chat_id": thread_chat_id},
                    )
                chat_policy_checker(disc_meta)

            if disc_entity is not None:
                thread_entity = disc_entity
                self._entities_by_id[thread_chat_id] = disc_entity
                thread_title = format_entity_name(disc_entity)
                thread_username = getattr(disc_entity, "username", None)

        # Try native GetRepliesRequest via iter_messages(reply_to=...)
        replies: list[dict[str, Any]] = []
        used_native_replies = False
        try:
            async def _fetch_native() -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                async for msg in client.iter_messages(
                    thread_entity,
                    reply_to=reply_target_id,
                    limit=bounded_limit,
                    reverse=True,
                ):
                    if _is_empty_service_message(msg):
                        continue
                    out.append(
                        self._format_raw_message(
                            msg,
                            chat_id=thread_chat_id,
                            chat_title=thread_title,
                            chat_username=thread_username,
                            max_chars=max_chars,
                        )
                    )
                return out

            replies = await self._rpc(_fetch_native)
            used_native_replies = True
        except (errors.RPCError, EntityResolutionError):
            used_native_replies = False

        # Fallback for basic groups, DMs, or non-threaded replies when GetRepliesRequest yields none
        if (not used_native_replies or not replies) and not is_broadcast:
            scan_cap = min(max(bounded_limit * 4, 120), 400)
            after_msgs = await self.get_messages(
                chat_id,
                limit=scan_cap,
                after_id=max(0, int(message_id) - 20),
                max_chars=max_chars,
            )
            recent_msgs = await self.get_messages(
                chat_id,
                limit=min(scan_cap, 200),
                max_chars=max_chars,
            )
            by_id: dict[int, dict[str, Any]] = {
                int(m["message_id"]): m for m in (recent_msgs + after_msgs)
            }
            by_id[int(root_msg["message_id"])] = root_msg
            window_msgs = list(by_id.values())

            # Walk upward along reply_to pointers from root_msg to find thread ancestors
            ancestors: list[dict[str, Any]] = []
            seen_ids: set[int] = {int(root_msg["message_id"])}
            cursor = root_msg
            while cursor.get("reply_to") and cursor["reply_to"].get("message_id"):
                parent_id = int(cursor["reply_to"]["message_id"])
                if parent_id in seen_ids:
                    break
                seen_ids.add(parent_id)
                parent = by_id.get(parent_id)
                if parent is None:
                    fetched_parents = await self.get_messages(chat_id, ids=[parent_id], max_chars=max_chars)
                    parent = fetched_parents[0] if fetched_parents else None
                if parent is None:
                    break
                ancestors.append(parent)
                cursor = parent

            # Collect descendants replying directly or transitively to root_msg
            chain_ids: set[int] = {int(root_msg["message_id"])}
            descendants: list[dict[str, Any]] = []
            for candidate in sorted(window_msgs, key=lambda m: int(m["message_id"])):
                cid_msg = int(candidate["message_id"])
                reply_block = candidate.get("reply_to")
                parent_id = int(reply_block["message_id"]) if reply_block and reply_block.get("message_id") else None
                if parent_id in chain_ids and cid_msg not in seen_ids:
                    chain_ids.add(cid_msg)
                    seen_ids.add(cid_msg)
                    descendants.append(candidate)

            combined = sorted(ancestors + descendants, key=lambda m: int(m["message_id"]))
            replies = combined[:bounded_limit]

        return {
            "root_message": root_msg,
            "thread_chat_id": thread_chat_id,
            "messages": replies,
            "total_returned": len(replies),
        }

    async def search_global_messages(
        self,
        query: str,
        *,
        limit: int = 40,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        max_chars: int = 2000,
    ) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("Search query cannot be empty.")

        client = await self._ensure_connected()
        since_norm = _ensure_utc(since_utc)
        until_norm = _ensure_utc(until_utc)
        bounded_limit = max(1, min(int(limit), 200))

        async def _collect() -> list[dict[str, Any]]:
            results: list[dict[str, Any]] = []
            async for msg in client.iter_messages(
                None,
                search=query.strip(),
                limit=bounded_limit,
                offset_date=until_norm,
            ):
                if _is_empty_service_message(msg):
                    continue
                msg_dt = _ensure_utc(getattr(msg, "date", None))
                if msg_dt is not None:
                    if until_norm is not None and msg_dt > until_norm:
                        continue
                    if since_norm is not None and msg_dt < since_norm:
                        break

                cid = _safe_peer_id(getattr(msg, "peer_id", None), me_id=self._me_id)
                if cid is None:
                    cid = getattr(msg, "chat_id", None)
                if cid is None:
                    continue
                cid_int = int(cid)
                chat_entity = getattr(msg, "chat", None)
                if chat_entity is not None:
                    self._entities_by_id.setdefault(cid_int, chat_entity)
                cached_chat = self._dialogs_by_id.get(cid_int)
                chat_title = (
                    cached_chat.get("title")
                    if cached_chat
                    else (format_entity_name(chat_entity) if chat_entity is not None else str(cid_int))
                )
                chat_username = (
                    cached_chat.get("username")
                    if cached_chat
                    else getattr(chat_entity, "username", None)
                )
                results.append(
                    self._format_raw_message(
                        msg,
                        chat_id=cid_int,
                        chat_title=chat_title,
                        chat_username=chat_username,
                        max_chars=max_chars,
                    )
                )
            return results

        return await self._rpc(_collect)

    async def list_participants(
        self,
        chat_id: int,
        *,
        query: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        bounded_limit = max(1, min(int(limit), 200))

        async def _collect() -> list[dict[str, Any]]:
            participants: list[dict[str, Any]] = []
            async for user in client.iter_participants(
                entity,
                limit=bounded_limit,
                search=query.strip() if isinstance(query, str) else "",
            ):
                username = getattr(user, "username", None)
                participants.append(
                    {
                        "user_id": int(user.id),
                        "name": format_entity_name(user),
                        "first_name": getattr(user, "first_name", None),
                        "last_name": getattr(user, "last_name", None),
                        "username": username.lstrip("@") if username else None,
                        "is_bot": bool(getattr(user, "bot", False)),
                        "role": _participant_role(getattr(user, "participant", None)),
                    }
                )
            return participants

        return await self._rpc(_collect)

    async def download_media(
        self,
        chat_id: int,
        message_id: int,
        target_path: Path,
        *,
        max_bytes: int,
    ) -> dict[str, Any]:
        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)

        raw = await self._rpc(lambda: client.get_messages(entity, ids=int(message_id)))
        msg = raw[0] if isinstance(raw, list) and raw else raw
        if msg is None or isinstance(msg, types.MessageEmpty):
            raise EntityResolutionError(f"Message {message_id} not found in chat {chat_id}.")
        raw_media = getattr(msg, "media", None)
        if not raw_media or getattr(msg, "file", None) is None:
            raise TelegramMCPError(
                f"Message {message_id} does not contain a downloadable media attachment.",
                error_type="no_media",
            )
        if isinstance(raw_media, types.MessageMediaPoll):
            raise TelegramMCPError(
                f"Message {message_id} is a poll and cannot be downloaded as media.",
                error_type="no_media",
            )
        if isinstance(raw_media, types.MessageMediaWebPage):
            wp = getattr(raw_media, "webpage", None)
            has_wp_file = wp is not None and (
                (getattr(wp, "document", None) is not None and not isinstance(wp.document, types.DocumentEmpty))
                or (getattr(wp, "photo", None) is not None and not isinstance(wp.photo, types.PhotoEmpty))
            )
            if not has_wp_file:
                raise TelegramMCPError(
                    f"Message {message_id} only contains a webpage link preview without downloadable media.",
                    error_type="no_media",
                )

        reported_size = getattr(msg.file, "size", None)
        if isinstance(reported_size, int) and reported_size > max_bytes:
            raise PolicyViolationError(
                f"Media attachment ({reported_size} bytes) exceeds limit ({max_bytes} bytes).",
                details={"size_bytes": reported_size, "max_bytes": max_bytes},
            )

        ensure_secure_dir(target_path.parent)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target_path.name}.",
            suffix=".part",
            dir=str(target_path.parent),
        )
        os.close(fd)
        tmp_path = Path(tmp_name)

        def _progress(received: int, total: int) -> None:
            if (total and total > max_bytes) or received > max_bytes:
                raise PolicyViolationError(
                    f"Download aborted: media size exceeds limit ({max_bytes} bytes).",
                    details={"received_bytes": received, "max_bytes": max_bytes},
                )

        try:
            downloaded = await self._rpc(
                lambda: client.download_media(
                    msg,
                    file=str(tmp_path),
                    progress_callback=_progress,
                )
            )
            if not downloaded or not tmp_path.exists():
                raise TelegramMCPError(
                    f"Failed to download media for message {message_id}.",
                    error_type="download_failed",
                )
            actual_size = tmp_path.stat().st_size
            if actual_size > max_bytes:
                raise PolicyViolationError(
                    f"Downloaded media ({actual_size} bytes) exceeds limit ({max_bytes} bytes).",
                    details={"size_bytes": actual_size, "max_bytes": max_bytes},
                )

            hasher = hashlib.sha256()
            with tmp_path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    hasher.update(chunk)
            sha256_hex = hasher.hexdigest()

            os.replace(tmp_path, target_path)
            os.chmod(target_path, 0o600)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        formatted = format_message(msg, chat_id=int(chat_id), max_chars=200)
        media_meta = formatted.get("media") or {}
        return {
            "ok": True,
            "chat_id": int(chat_id),
            "message_id": int(message_id),
            "path": str(target_path),
            "size_bytes": actual_size,
            "mime_type": getattr(msg.file, "mime_type", None) or media_meta.get("mime_type"),
            "media_type": media_meta.get("type"),
            "sha256": sha256_hex,
        }

    async def list_drafts(self) -> list[dict[str, Any]]:
        client = await self._ensure_connected()
        await self.list_dialogs(limit=None, include_archived=True)
        res = await self._rpc(lambda: client(functions.messages.GetAllDraftsRequest()))

        entity_map: dict[int, Any] = {}
        for entity_obj in itertools.chain(
            getattr(res, "users", None) or (),
            getattr(res, "chats", None) or (),
        ):
            pid = _safe_peer_id(entity_obj, me_id=self._me_id)
            if pid is not None:
                entity_map[int(pid)] = entity_obj
                self._entities_by_id[int(pid)] = entity_obj

        drafts: list[dict[str, Any]] = []
        for upd in getattr(res, "updates", None) or ():
            draft_obj = getattr(upd, "draft", None)
            if draft_obj is None or isinstance(draft_obj, types.DraftMessageEmpty):
                continue
            text = str(getattr(draft_obj, "message", None) or "")
            if not text.strip():
                continue

            cid = _safe_peer_id(getattr(upd, "peer", None), me_id=self._me_id)
            if cid is None:
                continue
            cid_int = int(cid)
            entity = entity_map.get(cid_int) or self._entities_by_id.get(cid_int)
            cached = self._dialogs_by_id.get(cid_int)
            chat_title = (
                cached.get("title")
                if cached
                else (format_entity_name(entity) if entity is not None else str(cid_int))
            )
            chat_username = (
                cached.get("username")
                if cached
                else getattr(entity, "username", None)
            )
            upd_topic_id = getattr(upd, "top_msg_id", None)
            formatted = format_draft(
                draft_obj,
                chat_id=cid_int,
                chat_title=chat_title,
                chat_username=chat_username,
                topic_id=int(upd_topic_id) if upd_topic_id is not None else None,
            )
            if cached:
                formatted["chat_type"] = cached.get("chat_type")
                formatted["archived"] = bool(cached.get("archived", False))
                formatted["folders"] = list(cached.get("folders", []))
                formatted["is_self"] = bool(cached.get("is_self", False))
            elif entity is not None:
                formatted["chat_type"] = classify_entity_type(entity)
                formatted["archived"] = False
                formatted["folders"] = []
                formatted["is_self"] = bool(self._me_id is not None and cid_int == self._me_id)
            drafts.append(formatted)

        return drafts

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
        if not clear and (not isinstance(text, str) or not text.strip()):
            raise ValueError("Draft text cannot be empty.")
        valid_reply = _validate_optional_positive_int(reply_to_msg_id, "reply_to_msg_id")
        valid_topic = _validate_optional_positive_int(topic_id, "topic_id")

        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        input_peer = utils.get_input_peer(entity)
        reply_hdr = _build_reply_to(valid_reply, valid_topic, for_draft=True)
        draft_msg = "" if clear else text

        await self._rpc(
            lambda: client(
                functions.messages.SaveDraftRequest(
                    peer=input_peer,
                    message=draft_msg,
                    no_webpage=not link_preview,
                    reply_to=reply_hdr,
                )
            )
        )

        if clear:
            return {
                "chat_id": int(chat_id),
                "cleared": True,
                "reply_to_msg_id": valid_reply,
                "topic_id": valid_topic,
            }

        cached = self._dialogs_by_id.get(int(chat_id))
        chat_title = cached.get("title") if cached else format_entity_name(entity)
        chat_username = cached.get("username") if cached else getattr(entity, "username", None)
        return format_draft(
            {
                "text": text,
                "date_utc": datetime.now(UTC),
                "reply_to_msg_id": valid_reply,
                "topic_id": valid_topic,
                "link_preview": link_preview,
            },
            chat_id=int(chat_id),
            chat_title=chat_title,
            chat_username=chat_username,
        )

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        reply_to_msg_id: int | None = None,
        topic_id: int | None = None,
        link_preview: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Message text cannot be empty.")
        valid_reply = _validate_optional_positive_int(reply_to_msg_id, "reply_to_msg_id")
        valid_topic = _validate_optional_positive_int(topic_id, "topic_id")

        client = await self._ensure_connected()
        entity = await self._get_entity_for_chat_id(chat_id)
        input_peer = utils.get_input_peer(entity)

        if valid_reply is not None and valid_topic is not None:
            reply_hdr = _build_reply_to(valid_reply, valid_topic)
            parsed_msg, parsed_entities = await client._parse_message_text(text, client.parse_mode)
            req = functions.messages.SendMessageRequest(
                peer=input_peer,
                message=parsed_msg,
                entities=parsed_entities or None,
                no_webpage=not link_preview,
                reply_to=reply_hdr,
            )
            sent_res = await self._rpc(lambda: client(req))
            sent_msg: Any = None
            if isinstance(sent_res, types.UpdateShortSentMessage):
                sent_msg = {
                    "id": sent_res.id,
                    "message": parsed_msg,
                    "date": sent_res.date,
                    "sender_id": self._me_id,
                    "sender": self._me,
                    "reply_to": {"message_id": valid_reply, "topic_id": valid_topic},
                    "media": sent_res.media,
                    "entities": sent_res.entities or parsed_entities,
                }
            else:
                sent_msg = client._get_response_message(req, sent_res, input_peer)
                if sent_msg is None:
                    sent_msg = {
                        "id": 0,
                        "message": parsed_msg,
                        "date": datetime.now(UTC),
                        "sender_id": self._me_id,
                        "sender": self._me,
                        "reply_to": {"message_id": valid_reply, "topic_id": valid_topic},
                        "entities": parsed_entities,
                    }
        else:
            effective_reply = valid_reply if valid_reply is not None else valid_topic
            sent_msg = await self._rpc(
                lambda: client.send_message(
                    input_peer,
                    text,
                    reply_to=effective_reply,
                    link_preview=link_preview,
                )
            )

        cached = self._dialogs_by_id.get(int(chat_id))
        chat_title = cached.get("title") if cached else format_entity_name(entity)
        chat_username = cached.get("username") if cached else getattr(entity, "username", None)
        return self._format_raw_message(
            sent_msg,
            chat_id=int(chat_id),
            chat_title=chat_title,
            chat_username=chat_username,
            max_chars=max(len(text), 2000),
        )
