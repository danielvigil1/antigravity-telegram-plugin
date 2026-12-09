"""Pure formatting helpers for Telegram chats, topics, drafts, and messages."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from .links import build_message_permalink

_CASHTAG_RE = re.compile(r"(?<![A-Za-z0-9_])(\$[A-Za-z][A-Za-z0-9_]{0,14})\b")
_HASHTAG_RE = re.compile(r"(?<![A-Za-z0-9_])(#[A-Za-z0-9_]{1,64})\b")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_])(@[A-Za-z][A-Za-z0-9_]{3,31})\b")
_URL_RE = re.compile(r"https?://[^\s<>\"'`]+")
_CHANNEL_ID_OFFSET = 1_000_000_000_000
_MAX_RICH_DEPTH = 24
_TRAILING_URL_PUNCT = ".,;:!?*~"
_URL_BRACKET_PAIRS = (("(", ")"), ("[", "]"), ("{", "}"))


def _clean_url(url: str) -> str:
    """Strip trailing sentence punctuation and unbalanced closing brackets from regex URLs."""
    cleaned = url.strip()
    while cleaned:
        before = cleaned
        cleaned = cleaned.rstrip(_TRAILING_URL_PUNCT)
        for open_ch, close_ch in _URL_BRACKET_PAIRS:
            while cleaned.endswith(close_ch) and cleaned.count(close_ch) > cleaned.count(open_ch):
                cleaned = cleaned[:-1]
        if cleaned == before:
            break
    return cleaned


def to_utc_iso(dt: datetime | str | None) -> str | None:
    """Convert a datetime or ISO string to canonical UTC ISO-8601 (`Z`) format."""
    if dt is None:
        return None
    if isinstance(dt, str):
        text = dt.strip()
        if not text:
            return None
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_plain_text(value: Any) -> str:
    """Extract string content from str or TL TextWithEntities-like objects."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    text = getattr(value, "text", None)
    if isinstance(text, str):
        return text
    return str(value)


def safe_truncate(text: str | None, max_chars: int) -> tuple[str, bool, int]:
    """Truncate text cleanly without exceeding max_chars; return (text, was_truncated, full_len)."""
    full = text or ""
    full_len = len(full)
    if max_chars <= 0 or full_len <= max_chars:
        return full, False, full_len
    if max_chars <= 3:
        return full[:max_chars], True, full_len
    return full[: max_chars - 1].rstrip() + "…", True, full_len


def _utf16_slice(text: str, offset: int, length: int) -> str:
    if not text or offset < 0 or length <= 0:
        return ""
    try:
        raw = text.encode("utf-16-le")
        start = offset * 2
        end = (offset + length) * 2
        if start >= len(raw):
            return ""
        return raw[start : min(end, len(raw))].decode("utf-16-le", errors="replace")
    except Exception:
        return text[offset : offset + length]


def _normalize_url_key(url: str) -> str:
    """Normalize a URL for duplicate checks without altering the stored link."""
    return url.strip().split("#", 1)[0].rstrip("/")


def _normalize_positive_int(value: Any) -> int | None:
    """Normalize non-positive or boolean IDs (e.g. Telegram draft reply_to_msg_id=0) to None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _dedupe_preserve(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        val = item.strip()
        if not val or val in seen:
            continue
        seen.add(val)
        out.append(val)
    return out


def extract_text_entities(text: str, entities: Any = None) -> dict[str, list[str]]:
    """Extract URLs, cashtags, hashtags, and mentions from message entities and raw text."""
    links: list[str] = []
    cashtags: list[str] = []
    hashtags: list[str] = []
    mentions: list[str] = []

    if entities:
        for ent in entities:
            cls_name = type(ent).__name__
            if isinstance(ent, dict):
                cls_name = ent.get("type", "")
                ent_url = ent.get("url")
                offset = ent.get("offset", 0)
                length = ent.get("length", 0)
            else:
                ent_url = getattr(ent, "url", None)
                offset = getattr(ent, "offset", 0)
                length = getattr(ent, "length", 0)

            snippet = _utf16_slice(text, offset, length) if text else ""
            if "TextUrl" in cls_name and ent_url:
                links.append(str(ent_url).strip())
            elif "Url" in cls_name and snippet:
                links.append(snippet.strip())
            elif "Cashtag" in cls_name and snippet:
                cashtags.append(snippet.upper() if snippet.startswith("$") else f"${snippet.upper()}")
            elif "Hashtag" in cls_name and snippet:
                hashtags.append(snippet)
            elif "Mention" in cls_name and snippet:
                mentions.append(snippet)

    if text:
        links.extend(_clean_url(match) for match in _URL_RE.findall(text))
        cashtags.extend(m.upper() for m in _CASHTAG_RE.findall(text))
        hashtags.extend(_HASHTAG_RE.findall(text))
        mentions.extend(_MENTION_RE.findall(text))

    return {
        "links": _dedupe_preserve(links),
        "cashtags": _dedupe_preserve(cashtags),
        "hashtags": _dedupe_preserve(hashtags),
        "mentions": _dedupe_preserve(mentions),
    }


def peer_to_marked_id(peer: Any) -> int | None:
    """Convert a Telethon Peer object, marked ID, or dict into a marked chat/user ID."""
    if peer is None:
        return None
    if isinstance(peer, int):
        return peer
    if isinstance(peer, dict):
        if "chat_id" in peer:
            return int(peer["chat_id"])
        if "user_id" in peer:
            return int(peer["user_id"])
        if "channel_id" in peer:
            return -(_CHANNEL_ID_OFFSET + abs(int(peer["channel_id"])))
        return None
    if hasattr(peer, "user_id") and getattr(peer, "user_id", None) is not None:
        return int(peer.user_id)
    if hasattr(peer, "channel_id") and getattr(peer, "channel_id", None) is not None:
        return -(_CHANNEL_ID_OFFSET + abs(int(peer.channel_id)))
    if hasattr(peer, "chat_id") and getattr(peer, "chat_id", None) is not None:
        cid = int(peer.chat_id)
        return -abs(cid) if cid > 0 else cid
    return None


def classify_entity_type(entity: Any) -> str:
    """Classify a Telethon User/Chat/Channel or duck-typed chat object."""
    if isinstance(entity, dict):
        if entity.get("chat_type"):
            return str(entity["chat_type"]).casefold()
        if entity.get("is_bot"):
            return "bot"
        if entity.get("forum"):
            return "forum"
        if entity.get("megagroup"):
            return "supergroup"
        if entity.get("broadcast"):
            return "channel"
        return "dm"

    explicit = getattr(entity, "chat_type", None)
    if explicit:
        return str(explicit).casefold()

    cls_name = type(entity).__name__.casefold()
    if getattr(entity, "bot", False) or getattr(entity, "is_bot", False):
        return "bot"
    if getattr(entity, "forum", False):
        return "forum"
    if getattr(entity, "megagroup", False):
        return "supergroup"
    if getattr(entity, "broadcast", False):
        return "channel"
    if "channel" in cls_name:
        return "supergroup" if getattr(entity, "megagroup", False) else "channel"
    if "chat" in cls_name:
        return "basic_group"
    return "dm"


def format_entity_name(entity: Any) -> str:
    """Extract a readable display name or title from a User/Chat/Channel object."""
    if entity is None:
        return "Unknown"
    if isinstance(entity, dict):
        if entity.get("title"):
            return str(entity["title"])
        parts = [entity.get("first_name"), entity.get("last_name")]
        joined = " ".join(str(p).strip() for p in parts if p and str(p).strip())
        if joined:
            return joined
        if entity.get("name"):
            return str(entity["name"])
        if entity.get("username"):
            return f"@{str(entity['username']).lstrip('@')}"
        return str(entity.get("id", "Unknown"))

    title = getattr(entity, "title", None)
    if title:
        return str(title)
    first = getattr(entity, "first_name", None)
    last = getattr(entity, "last_name", None)
    joined = " ".join(str(p).strip() for p in (first, last) if p and str(p).strip())
    if joined:
        return joined
    name = getattr(entity, "name", None)
    if name:
        return str(name)
    username = getattr(entity, "username", None)
    if username:
        return f"@{str(username).lstrip('@')}"
    return str(getattr(entity, "id", "Unknown"))


def _format_reactions(reactions: Any) -> list[dict[str, Any]]:
    if not reactions:
        return []
    results = getattr(reactions, "results", None)
    if results is None and isinstance(reactions, dict):
        results = reactions.get("results")
    if results is None and isinstance(reactions, list):
        results = reactions
    if not results:
        return []

    formatted: list[dict[str, Any]] = []
    for item in results:
        if isinstance(item, dict):
            emoji = item.get("emoji") or item.get("emoticon")
            count = item.get("count", 0)
        else:
            rxn = getattr(item, "reaction", None)
            count = getattr(item, "count", 0)
            if isinstance(rxn, str):
                emoji = rxn
            elif hasattr(rxn, "emoticon"):
                emoji = rxn.emoticon
            elif hasattr(rxn, "document_id"):
                emoji = f"custom:{rxn.document_id}"
            elif type(rxn).__name__ == "ReactionPaid":
                emoji = "paid_star"
            else:
                emoji = str(rxn) if rxn is not None else "?"
        if emoji and count:
            formatted.append({"emoji": str(emoji), "count": int(count)})
    return formatted


def _extract_photo_size_bytes(photo: Any) -> int | None:
    sizes = getattr(photo, "sizes", None) or []
    best: int | None = None
    for sz in sizes:
        sz_cls = type(sz).__name__
        if sz_cls == "PhotoSizeEmpty":
            continue
        progressive = getattr(sz, "sizes", None)
        if isinstance(progressive, (list, tuple)) and progressive:
            cand = max((int(v) for v in progressive if isinstance(v, int)), default=None)
            if cand is not None:
                best = max(best, cand) if best is not None else cand
            continue
        direct = getattr(sz, "size", None)
        if isinstance(direct, int):
            best = max(best, direct) if best is not None else direct
            continue
        raw_bytes = getattr(sz, "bytes", None)
        if isinstance(raw_bytes, (bytes, bytearray)):
            cand = len(raw_bytes)
            best = max(best, cand) if best is not None else cand
    return best


def _extract_document_meta(doc: Any) -> dict[str, Any]:
    mime_type = getattr(doc, "mime_type", None)
    size_bytes = getattr(doc, "size", None)
    filename = None
    duration_sec = None
    media_type = "document"
    for attr in getattr(doc, "attributes", []) or []:
        acls = type(attr).__name__
        if "Filename" in acls:
            filename = getattr(attr, "file_name", None)
        elif "Video" in acls:
            media_type = "video"
            duration_sec = getattr(attr, "duration", None)
        elif "Audio" in acls:
            media_type = "voice" if getattr(attr, "voice", False) else "audio"
            duration_sec = getattr(attr, "duration", None)
        elif "Sticker" in acls:
            media_type = "sticker"
        elif "Animated" in acls:
            media_type = "gif"
    return {
        "type": media_type,
        "mime_type": mime_type,
        "filename": filename,
        "size_bytes": int(size_bytes) if isinstance(size_bytes, int) else None,
        "duration_sec": duration_sec,
        "downloadable": True,
    }


def _format_media(media: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return (media_dict, poll_dict) from Telethon MessageMedia or duck-typed media."""
    if not media:
        return None, None

    if isinstance(media, dict):
        if media.get("poll"):
            return None, media["poll"]
        return media, None

    cls_name = type(media).__name__
    if cls_name == "MessageMediaEmpty":
        return None, None

    # Poll
    poll_obj = getattr(media, "poll", None)
    if poll_obj is not None or "Poll" in cls_name:
        poll = poll_obj or media
        results = getattr(media, "results", None)
        counts_by_opt: dict[bytes, int] = {}
        if results and getattr(results, "results", None):
            for r in results.results:
                opt = getattr(r, "option", b"")
                counts_by_opt[opt] = getattr(r, "voters", 0)
        options = []
        for ans in getattr(poll, "answers", []) or []:
            opt_bytes = getattr(ans, "option", b"")
            options.append(
                {
                    "text": extract_plain_text(getattr(ans, "text", "")),
                    "voters": counts_by_opt.get(opt_bytes),
                }
            )
        poll_dict = {
            "question": extract_plain_text(getattr(poll, "question", "")),
            "closed": bool(getattr(poll, "closed", False)),
            "total_voters": getattr(results, "total_voters", None) if results else None,
            "options": options,
        }
        return {"type": "poll", "downloadable": False}, poll_dict

    # WebPage
    webpage = getattr(media, "webpage", None)
    if webpage is not None or "WebPage" in cls_name:
        wp = webpage or media
        if type(wp).__name__ == "WebPageEmpty":
            return None, None
        wp_url = getattr(wp, "url", None)
        wp_title = getattr(wp, "title", None)
        wp_site = getattr(wp, "site_name", None)
        wp_desc = getattr(wp, "description", None)
        wp_doc = getattr(wp, "document", None)
        wp_photo = getattr(wp, "photo", None)

        extra_file: dict[str, Any] = {}
        downloadable = False
        if wp_doc is not None and type(wp_doc).__name__ != "DocumentEmpty":
            extra_file = _extract_document_meta(wp_doc)
            downloadable = True
        elif wp_photo is not None and type(wp_photo).__name__ != "PhotoEmpty":
            extra_file = {
                "mime_type": "image/jpeg",
                "filename": f"webpage_photo_{getattr(wp_photo, 'id', 'image')}.jpg",
                "size_bytes": _extract_photo_size_bytes(wp_photo),
            }
            downloadable = True

        if any((wp_url, wp_title, wp_site, wp_desc, downloadable)):
            out: dict[str, Any] = {
                "type": "webpage",
                "downloadable": downloadable,
                "webpage": {
                    "url": wp_url,
                    "title": wp_title,
                    "site_name": wp_site,
                    "description": safe_truncate(wp_desc, 400)[0] if wp_desc else None,
                },
            }
            for k in ("mime_type", "filename", "size_bytes", "duration_sec"):
                if k in extra_file and extra_file[k] is not None:
                    out[k] = extra_file[k]
            return out, None
        return None, None

    # Photo
    photo = getattr(media, "photo", None)
    if photo is not None or "Photo" in cls_name:
        target_photo = photo if photo is not None else media
        if type(target_photo).__name__ == "PhotoEmpty":
            return None, None
        return (
            {
                "type": "photo",
                "mime_type": "image/jpeg",
                "filename": f"photo_{getattr(target_photo, 'id', 'image')}.jpg",
                "size_bytes": _extract_photo_size_bytes(target_photo),
                "downloadable": True,
            },
            None,
        )

    # Document / Video / Audio / Sticker / File
    doc = getattr(media, "document", None)
    if doc is not None or "Document" in cls_name:
        target_doc = doc if doc is not None else media
        if type(target_doc).__name__ == "DocumentEmpty":
            return None, None
        return _extract_document_meta(target_doc), None

    return {"type": cls_name, "downloadable": False}, None


def _extract_reply_info(msg: Any) -> tuple[int | None, int | None, str | None]:
    """Return (reply_to_msg_id, topic_id, quote_text) from a message."""
    explicit_topic = getattr(msg, "topic_id", None)
    reply_header = getattr(msg, "reply_to", None)
    if isinstance(reply_header, dict):
        rmsg = reply_header.get("message_id") or reply_header.get("reply_to_msg_id")
        topic_id = reply_header.get("topic_id") or reply_header.get("reply_to_top_id") or explicit_topic
        quote = reply_header.get("quote_text")
        return rmsg, topic_id, quote

    if reply_header is not None and not isinstance(reply_header, int):
        rmsg = getattr(reply_header, "reply_to_msg_id", None)
        top_id = getattr(reply_header, "reply_to_top_id", None)
        is_forum_topic = bool(getattr(reply_header, "forum_topic", False))
        topic_id = explicit_topic
        if topic_id is None and is_forum_topic:
            topic_id = top_id or rmsg
        quote = getattr(reply_header, "quote_text", None)
        return rmsg, topic_id, quote

    rmsg_fallback = getattr(msg, "reply_to_msg_id", None)
    return rmsg_fallback, explicit_topic, None


def _extract_forward_info(msg: Any, fwd_sender_info: dict[str, Any] | None = None) -> dict[str, Any] | None:
    fwd = getattr(msg, "fwd_from", None) or getattr(msg, "forward", None)
    if not fwd:
        return None
    if isinstance(fwd, dict):
        return {
            "from_name": fwd.get("from_name"),
            "from_id": fwd.get("from_id"),
            "channel_post_id": fwd.get("channel_post_id") or fwd.get("channel_post"),
            "orig_date_utc": to_utc_iso(fwd.get("orig_date_utc") or fwd.get("date")),
        }

    from_id = peer_to_marked_id(getattr(fwd, "from_id", None))
    from_name = getattr(fwd, "from_name", None)
    if not from_name and fwd_sender_info:
        from_name = fwd_sender_info.get("name")
    return {
        "from_name": from_name,
        "from_id": from_id,
        "channel_post_id": getattr(fwd, "channel_post", None),
        "orig_date_utc": to_utc_iso(getattr(fwd, "date", None)),
    }


def format_chat(
    dialog_or_chat: Any,
    folder_names: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize a Telethon Dialog, Entity, or dict into a clean chat descriptor."""
    if isinstance(dialog_or_chat, dict):
        cid = int(dialog_or_chat["chat_id"])
        ctype = str(dialog_or_chat.get("chat_type", "dm")).casefold()
        username = dialog_or_chat.get("username")
        return {
            "chat_id": cid,
            "title": dialog_or_chat.get("title") or format_entity_name(dialog_or_chat),
            "username": username.lstrip("@") if username else None,
            "chat_type": ctype,
            "is_forum": bool(dialog_or_chat.get("is_forum", ctype == "forum")),
            "unread_count": int(dialog_or_chat.get("unread_count", 0) or 0),
            "unread_mentions_count": int(dialog_or_chat.get("unread_mentions_count", 0) or 0),
            "archived": bool(dialog_or_chat.get("archived", False)),
            "pinned": bool(dialog_or_chat.get("pinned", False)),
            "folders": list(folder_names if folder_names is not None else dialog_or_chat.get("folders", [])),
            "last_message_date_utc": to_utc_iso(dialog_or_chat.get("last_message_date_utc")),
        }

    entity = getattr(dialog_or_chat, "entity", dialog_or_chat)
    cid = getattr(dialog_or_chat, "id", None)
    if cid is None:
        cid = getattr(entity, "id", 0)
    ctype = classify_entity_type(entity)
    username = getattr(entity, "username", None)
    raw_dialog = getattr(dialog_or_chat, "dialog", None)
    last_msg = getattr(dialog_or_chat, "message", None)
    last_date = getattr(dialog_or_chat, "date", None) or getattr(last_msg, "date", None)

    return {
        "chat_id": int(cid),
        "title": getattr(dialog_or_chat, "name", None) or format_entity_name(entity),
        "username": username.lstrip("@") if username else None,
        "chat_type": ctype,
        "is_forum": bool(getattr(entity, "forum", False) or ctype == "forum"),
        "unread_count": int(getattr(dialog_or_chat, "unread_count", 0) or 0),
        "unread_mentions_count": int(getattr(raw_dialog, "unread_mentions_count", 0) or 0),
        "archived": bool(getattr(dialog_or_chat, "archived", False)),
        "pinned": bool(getattr(dialog_or_chat, "pinned", False)),
        "folders": list(folder_names or []),
        "last_message_date_utc": to_utc_iso(last_date),
    }


def format_topic(topic: Any) -> dict[str, Any]:
    """Normalize a Telethon ForumTopic or dict."""
    if isinstance(topic, dict):
        return {
            "topic_id": int(topic["topic_id"]),
            "title": str(topic.get("title", "")),
            "unread_count": int(topic.get("unread_count", 0) or 0),
            "top_message_id": topic.get("top_message_id"),
            "closed": bool(topic.get("closed", False)),
            "pinned": bool(topic.get("pinned", False)),
            "date_utc": to_utc_iso(topic.get("date_utc")),
        }
    return {
        "topic_id": int(getattr(topic, "id", 0)),
        "title": str(getattr(topic, "title", "")),
        "unread_count": int(getattr(topic, "unread_count", 0) or 0),
        "top_message_id": getattr(topic, "top_message", None),
        "closed": bool(getattr(topic, "closed", False)),
        "pinned": bool(getattr(topic, "pinned", False)),
        "date_utc": to_utc_iso(getattr(topic, "date", None)),
    }


_BUTTON_TYPE_RULES: tuple[tuple[str, str], ...] = (
    ("WebView", "webview"),
    ("UrlAuth", "url"),
    ("Url", "url"),
    ("Copy", "copy"),
    ("Callback", "callback"),
    ("SwitchInline", "switch_inline"),
    ("UserProfile", "user_profile"),
    ("RequestPhone", "request_phone"),
    ("RequestGeoLocation", "request_location"),
    ("RequestPoll", "request_poll"),
    ("RequestPeer", "request_peer"),
    ("Game", "game"),
    ("Buy", "buy"),
    ("Disabled", "disabled"),
)

_HEADING_PREFIX_MAP: dict[str, str] = {
    "PageBlockTitle": "# ",
    "PageBlockHeading1": "# ",
    "PageBlockSubtitle": "## ",
    "PageBlockHeader": "## ",
    "PageBlockHeading2": "## ",
    "PageBlockSubheader": "### ",
    "PageBlockHeading3": "### ",
    "PageBlockHeading4": "#### ",
    "PageBlockHeading5": "##### ",
    "PageBlockHeading6": "###### ",
}


def _normalize_button_type(raw_type: str, has_url: bool) -> str:
    for token, canonical in _BUTTON_TYPE_RULES:
        if token in raw_type:
            return canonical
    if has_url:
        return "url"
    if raw_type:
        cleaned = (
            raw_type.removeprefix("InlineButtonType")
            .removeprefix("ButtonType")
            .strip()
            .casefold()
        )
        return cleaned or "button"
    return "button"


def _extract_button_dict(
    label: Any,
    btn_type: Any,
    fallback_url: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize a single Telegram inline/reply/page button into a compact dictionary."""
    label_str = str(label or "").strip()
    if isinstance(btn_type, dict):
        raw_tname = str(btn_type.get("type") or "")
        url_val = btn_type.get("url") or fallback_url
        copy_val = btn_type.get("copy_text")
    elif btn_type is not None:
        raw_tname = type(btn_type).__name__
        url_val = getattr(btn_type, "url", None) or fallback_url
        copy_val = getattr(btn_type, "copy_text", None)
    else:
        raw_tname = ""
        url_val = fallback_url
        copy_val = None

    cleaned_url = str(url_val).strip() if isinstance(url_val, str) and url_val.strip() else None
    cleaned_copy = str(copy_val).strip() if isinstance(copy_val, str) and copy_val.strip() else None
    if not label_str and not cleaned_url and not cleaned_copy:
        return None, None

    btype = _normalize_button_type(raw_tname, has_url=cleaned_url is not None)
    out: dict[str, Any] = {"text": label_str, "type": btype}
    if cleaned_url is not None:
        out["url"] = cleaned_url
    if cleaned_copy is not None:
        out["copy_text"] = cleaned_copy
    return out, cleaned_url


def _dedupe_buttons(buttons: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for btn in buttons:
        key = (
            str(btn.get("text") or ""),
            str(btn.get("type") or ""),
            str(btn.get("url") or ""),
            str(btn.get("copy_text") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(btn)
    return out


def _extract_reply_markup_buttons(markup: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract inline/reply keyboard buttons and embedded button URLs from reply_markup."""
    if not markup:
        return [], []
    if isinstance(markup, dict):
        rows = markup.get("rows") or []
    else:
        rows = getattr(markup, "rows", None) or []

    buttons: list[dict[str, Any]] = []
    urls: list[str] = []
    for row in rows:
        row_btns = row.get("buttons", []) if isinstance(row, dict) else (getattr(row, "buttons", None) or [])
        for btn in row_btns:
            if isinstance(btn, dict):
                btn_dict, btn_url = _extract_button_dict(
                    btn.get("text", ""),
                    btn.get("type"),
                    fallback_url=btn.get("url"),
                )
            else:
                btn_dict, btn_url = _extract_button_dict(
                    getattr(btn, "text", ""),
                    getattr(btn, "type", None),
                    fallback_url=getattr(btn, "url", None),
                )
            if btn_dict is not None:
                buttons.append(btn_dict)
            if btn_url:
                urls.append(btn_url)
    return _dedupe_buttons(buttons), _dedupe_preserve(urls)


def _render_rich_text(
    rt: Any,
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int = 0,
) -> str:
    """Render Telethon TypeRichText nodes into Markdown while collecting links and buttons."""
    if rt is None or depth > _MAX_RICH_DEPTH:
        return ""
    if isinstance(rt, str):
        return rt
    if isinstance(rt, dict):
        cls_name = str(rt.get("type") or "")
        if "TextConcat" in cls_name or "texts" in rt:
            return "".join(
                _render_rich_text(part, urls_out, buttons_out, depth + 1)
                for part in (rt.get("texts") or [])
            )
        inner = _render_rich_text(rt.get("text"), urls_out, buttons_out, depth + 1)
        if rt.get("url"):
            cleaned = str(rt["url"]).strip()
            if cleaned:
                urls_out.append(cleaned)
                return f"[{inner}]({cleaned})" if inner and inner != cleaned else (inner or cleaned)
        return inner

    cls_name = type(rt).__name__
    if cls_name == "TextEmpty":
        return ""
    if cls_name == "TextPlain":
        return str(getattr(rt, "text", "") or "")
    if cls_name == "TextConcat":
        return "".join(
            _render_rich_text(part, urls_out, buttons_out, depth + 1)
            for part in (getattr(rt, "texts", None) or [])
        )
    if cls_name == "TextMath":
        return str(getattr(rt, "source", "") or "")

    inner_node = getattr(rt, "text", None)
    inner = _render_rich_text(inner_node, urls_out, buttons_out, depth + 1) if inner_node is not None else ""

    if cls_name == "TextBold":
        return f"**{inner}**" if inner.strip() else inner
    if cls_name == "TextItalic":
        return f"*{inner}*" if inner.strip() else inner
    if cls_name == "TextFixed":
        return f"`{inner}`" if inner else ""
    if cls_name == "TextStrike":
        return f"~~{inner}~~" if inner.strip() else inner
    if cls_name == "TextUrl":
        raw_url = getattr(rt, "url", None)
        cleaned = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else ""
        if cleaned:
            urls_out.append(cleaned)
            return f"[{inner}]({cleaned})" if inner and inner != cleaned else (inner or cleaned)
        return inner
    if cls_name == "TextAutoUrl":
        cleaned = _clean_url(inner)
        if cleaned:
            urls_out.append(cleaned)
        return inner
    if cls_name == "TextEmail":
        email = str(getattr(rt, "email", "") or "").strip()
        return inner or email
    if cls_name == "TextButton":
        btn_dict, btn_url = _extract_button_dict(inner, getattr(rt, "type", None))
        if btn_dict is not None:
            buttons_out.append(btn_dict)
        if btn_url:
            urls_out.append(btn_url)
        return inner
    return inner


def _render_caption(
    caption: Any,
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int,
) -> str:
    if caption is None or depth > _MAX_RICH_DEPTH:
        return ""
    if isinstance(caption, dict):
        text_node = caption.get("text")
        credit_node = caption.get("credit")
    else:
        text_node = getattr(caption, "text", None)
        credit_node = getattr(caption, "credit", None)
    text_str = _render_rich_text(text_node, urls_out, buttons_out, depth + 1).strip()
    credit_str = _render_rich_text(credit_node, urls_out, buttons_out, depth + 1).strip()
    if text_str and credit_str:
        return f"{text_str} — {credit_str}"
    return text_str or credit_str


def _render_blocks_seq(
    blocks: Iterable[Any],
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int,
) -> str:
    if depth > _MAX_RICH_DEPTH:
        return ""
    parts = [
        rendered
        for b in blocks
        if (rendered := _render_page_block(b, urls_out, buttons_out, depth + 1).strip())
    ]
    return "\n\n".join(parts)


def _prefix_quote_lines(text: str, header: str | None = None) -> str:
    lines = text.splitlines() or [""]
    prefixed = [f"> {line}" if line else ">" for line in lines]
    if header:
        return "\n".join([f"> {header}", *prefixed])
    return "\n".join(prefixed)


def _render_list_block(
    block: Any,
    *,
    ordered: bool,
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int,
) -> str:
    items = (block.get("items") if isinstance(block, dict) else getattr(block, "items", None)) or []
    start = int(getattr(block, "start", None) or 1) if not isinstance(block, dict) else int(block.get("start") or 1)
    lines: list[str] = []
    for idx, item in enumerate(items):
        if ordered:
            num_val = getattr(item, "num", None) if not isinstance(item, dict) else item.get("num")
            prefix = f"{num_val or (start + idx)}. "
        else:
            has_box = bool(getattr(item, "checkbox", False) if not isinstance(item, dict) else item.get("checkbox", False))
            is_checked = bool(getattr(item, "checked", False) if not isinstance(item, dict) else item.get("checked", False))
            prefix = ("- [x] " if is_checked else "- [ ] ") if has_box else "- "

        item_text = getattr(item, "text", None) if not isinstance(item, dict) else item.get("text")
        item_blocks = getattr(item, "blocks", None) if not isinstance(item, dict) else item.get("blocks")
        if item_text is not None:
            body = _render_rich_text(item_text, urls_out, buttons_out, depth + 1).strip()
        elif item_blocks:
            body = _render_blocks_seq(item_blocks, urls_out, buttons_out, depth + 1).strip()
        else:
            body = ""
        if body:
            first_line, *rest = body.splitlines()
            lines.append(f"{prefix}{first_line}")
            for cont in rest:
                lines.append(f"  {cont}")
    return "\n".join(lines)


def _render_table_block(
    block: Any,
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int,
) -> str:
    title_node = block.get("title") if isinstance(block, dict) else getattr(block, "title", None)
    title = _render_rich_text(title_node, urls_out, buttons_out, depth + 1).strip()
    raw_rows = (block.get("rows") if isinstance(block, dict) else getattr(block, "rows", None)) or []

    rendered_rows: list[list[str]] = []
    for row in raw_rows:
        cells = (row.get("cells") if isinstance(row, dict) else getattr(row, "cells", None)) or []
        row_cells: list[str] = []
        for cell in cells:
            c_text = cell.get("text") if isinstance(cell, dict) else getattr(cell, "text", None)
            rendered = _render_rich_text(c_text, urls_out, buttons_out, depth + 1).strip()
            rendered = " ".join(rendered.splitlines()).replace("|", "\\|")
            row_cells.append(rendered)
        if row_cells:
            rendered_rows.append(row_cells)

    if not rendered_rows:
        return f"**{title}**" if title else ""

    num_cols = max(len(r) for r in rendered_rows)
    padded = [r + [""] * (num_cols - len(r)) for r in rendered_rows]
    table_lines = [
        "| " + " | ".join(padded[0]) + " |",
        "| " + " | ".join("---" for _ in range(num_cols)) + " |",
    ]
    for row in padded[1:]:
        table_lines.append("| " + " | ".join(row) + " |")
    table_str = "\n".join(table_lines)
    return f"**{title}**\n\n{table_str}" if title else table_str


def _render_page_block(
    block: Any,
    urls_out: list[str],
    buttons_out: list[dict[str, Any]],
    depth: int = 0,
) -> str:
    """Render a single Telethon TypePageBlock into clean Markdown."""
    if block is None or depth > _MAX_RICH_DEPTH:
        return ""
    if isinstance(block, dict):
        if "blocks" in block:
            return _render_blocks_seq(block["blocks"], urls_out, buttons_out, depth)
        return _render_rich_text(block.get("text"), urls_out, buttons_out, depth + 1).strip()

    cls_name = type(block).__name__
    if cls_name == "PageBlockDivider":
        return "---"
    if cls_name in _HEADING_PREFIX_MAP:
        heading = _render_rich_text(getattr(block, "text", None), urls_out, buttons_out, depth + 1).strip()
        return f"{_HEADING_PREFIX_MAP[cls_name]}{heading}" if heading else ""
    if cls_name in {"PageBlockParagraph", "PageBlockKicker"}:
        return _render_rich_text(getattr(block, "text", None), urls_out, buttons_out, depth + 1).strip()
    if cls_name == "PageBlockPreformatted":
        lang = str(getattr(block, "language", "") or "").strip()
        code = _render_rich_text(getattr(block, "text", None), urls_out, buttons_out, depth + 1)
        return f"```{lang}\n{code}\n```" if code.strip() else ""
    if cls_name == "PageBlockMath":
        return str(getattr(block, "source", "") or "").strip()
    if cls_name == "PageBlockThinking":
        body = _render_rich_text(getattr(block, "text", None), urls_out, buttons_out, depth + 1).strip()
        return _prefix_quote_lines(body, "[Thinking]") if body else ""
    if cls_name in {"PageBlockBlockquote", "PageBlockPullquote"}:
        body = _render_rich_text(getattr(block, "text", None), urls_out, buttons_out, depth + 1).strip()
        cap = _render_rich_text(getattr(block, "caption", None), urls_out, buttons_out, depth + 1).strip()
        combined = f"{body}\n— {cap}" if (body and cap) else (body or cap)
        return _prefix_quote_lines(combined) if combined else ""
    if cls_name == "PageBlockBlockquoteBlocks":
        body = _render_blocks_seq(getattr(block, "blocks", None) or [], urls_out, buttons_out, depth)
        cap = _render_rich_text(getattr(block, "caption", None), urls_out, buttons_out, depth + 1).strip()
        combined = f"{body}\n— {cap}" if (body and cap) else (body or cap)
        return _prefix_quote_lines(combined) if combined else ""
    if cls_name == "PageBlockDetails":
        title = _render_rich_text(getattr(block, "title", None), urls_out, buttons_out, depth + 1).strip()
        inner = _render_blocks_seq(getattr(block, "blocks", None) or [], urls_out, buttons_out, depth)
        if title and inner:
            return f"**{title}**\n{inner}"
        return f"**{title}**" if title else inner
    if cls_name == "PageBlockList":
        return _render_list_block(block, ordered=False, urls_out=urls_out, buttons_out=buttons_out, depth=depth)
    if cls_name == "PageBlockOrderedList":
        return _render_list_block(block, ordered=True, urls_out=urls_out, buttons_out=buttons_out, depth=depth)
    if cls_name == "PageBlockTable":
        return _render_table_block(block, urls_out, buttons_out, depth)
    if cls_name == "PageBlockButtonRow":
        for btn in getattr(block, "buttons", None) or []:
            label = _render_rich_text(getattr(btn, "text", None), urls_out, buttons_out, depth + 1).strip()
            btn_dict, btn_url = _extract_button_dict(label, getattr(btn, "type", None))
            if btn_dict is not None:
                buttons_out.append(btn_dict)
            if btn_url:
                urls_out.append(btn_url)
        return ""
    if cls_name == "PageBlockAuthorDate":
        author = _render_rich_text(getattr(block, "author", None), urls_out, buttons_out, depth + 1).strip()
        pub_dt = to_utc_iso(getattr(block, "published_date", None))
        if author and pub_dt:
            return f"*{author} · {pub_dt}*"
        return f"*{author}*" if author else (pub_dt or "")
    if cls_name == "PageBlockRelatedArticles":
        title = _render_rich_text(getattr(block, "title", None), urls_out, buttons_out, depth + 1).strip()
        lines = [f"**{title}**"] if title else []
        for art in getattr(block, "articles", None) or []:
            a_url = str(getattr(art, "url", "") or "").strip()
            a_title = str(getattr(art, "title", "") or "").strip() or a_url
            if a_url:
                urls_out.append(a_url)
                lines.append(f"- [{a_title}]({a_url})")
            elif a_title:
                lines.append(f"- {a_title}")
        return "\n".join(lines)
    if cls_name == "PageBlockCover":
        return _render_page_block(getattr(block, "cover", None), urls_out, buttons_out, depth + 1)
    if cls_name == "PageBlockEmbedPost":
        body = _render_blocks_seq(getattr(block, "blocks", None) or [], urls_out, buttons_out, depth)
        url = str(getattr(block, "url", "") or "").strip()
        if url:
            urls_out.append(url)
        cap = _render_caption(getattr(block, "caption", None), urls_out, buttons_out, depth)
        parts = [p for p in (body, cap, url) if p]
        return "\n".join(parts)
    if cls_name in {"PageBlockCollage", "PageBlockSlideshow"}:
        body = _render_blocks_seq(getattr(block, "items", None) or [], urls_out, buttons_out, depth)
        cap = _render_caption(getattr(block, "caption", None), urls_out, buttons_out, depth)
        return "\n".join(p for p in (body, cap) if p)
    if cls_name in {"PageBlockPhoto", "PageBlockDocument", "PageBlockAudio", "PageBlockVideo", "PageBlockEmbed", "PageBlockMap"}:
        b_url = getattr(block, "url", None)
        if isinstance(b_url, str) and b_url.strip():
            urls_out.append(b_url.strip())
        cap = _render_caption(getattr(block, "caption", None), urls_out, buttons_out, depth)
        return cap

    text_attr = getattr(block, "text", None)
    if text_attr is not None:
        return _render_rich_text(text_attr, urls_out, buttons_out, depth + 1).strip()
    sub_blocks = getattr(block, "blocks", None)
    if sub_blocks:
        return _render_blocks_seq(sub_blocks, urls_out, buttons_out, depth)
    return ""


def _extract_rich_message(rich_msg: Any) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Extract Markdown text, links, and inline buttons from a Telegram RichMessage object."""
    if not rich_msg:
        return "", [], []
    blocks = (
        rich_msg.get("blocks", [])
        if isinstance(rich_msg, dict)
        else (getattr(rich_msg, "blocks", None) or [])
    )
    urls: list[str] = []
    buttons: list[dict[str, Any]] = []
    text = _render_blocks_seq(blocks, urls, buttons, depth=0)
    return text, _dedupe_preserve(urls), _dedupe_buttons(buttons)


def format_message(
    msg: Any,
    *,
    chat_id: int,
    chat_title: str | None = None,
    chat_username: str | None = None,
    sender_info: dict[str, Any] | None = None,
    fwd_sender_info: dict[str, Any] | None = None,
    reply_preview: dict[str, Any] | None = None,
    max_chars: int = 2000,
) -> dict[str, Any]:
    """Normalize a Telethon Message or fake message into a structured dictionary."""
    if isinstance(msg, dict) and "message_id" in msg and "date_utc" in msg and "text_truncated" in msg:
        out = dict(msg)
        out.setdefault("buttons", [])
        return out

    msg_id = int(msg["id"] if isinstance(msg, dict) else getattr(msg, "id", 0))
    raw_text = (
        msg.get("message", msg.get("text", ""))
        if isinstance(msg, dict)
        else getattr(msg, "message", None)
    )
    if raw_text is None and not isinstance(msg, dict):
        raw_text = getattr(msg, "raw_text", None) or getattr(msg, "text", "") or ""
    raw_text = str(raw_text or "")

    entities_raw = msg.get("entities") if isinstance(msg, dict) else getattr(msg, "entities", None)
    extracted = extract_text_entities(raw_text, entities_raw)

    rich_msg = msg.get("rich_message") if isinstance(msg, dict) else getattr(msg, "rich_message", None)
    rich_text, rich_urls, rich_buttons = _extract_rich_message(rich_msg)
    if rich_text:
        rich_extracted = extract_text_entities(rich_text, None)
        for key in ("links", "cashtags", "hashtags", "mentions"):
            extracted[key] = _dedupe_preserve([*extracted[key], *rich_extracted[key]])
        if not raw_text.strip():
            raw_text = rich_text
        elif rich_text not in raw_text:
            raw_text = f"{raw_text}\n\n{rich_text}"

    reply_markup = msg.get("reply_markup") if isinstance(msg, dict) else getattr(msg, "reply_markup", None)
    markup_buttons, markup_urls = _extract_reply_markup_buttons(reply_markup)
    buttons = _dedupe_buttons([*rich_buttons, *markup_buttons])
    if rich_urls or markup_urls:
        extracted["links"] = _dedupe_preserve([*extracted["links"], *rich_urls, *markup_urls])

    trunc_text, was_truncated, full_len = safe_truncate(raw_text, max_chars)

    if sender_info is None:
        sender_obj = msg.get("sender") if isinstance(msg, dict) else getattr(msg, "sender", None)
        sid = (
            (msg.get("sender_id") if isinstance(msg, dict) else getattr(msg, "sender_id", None))
            or peer_to_marked_id(msg.get("from_id") if isinstance(msg, dict) else getattr(msg, "from_id", None))
        )
        if sender_obj is not None:
            s_user = (
                sender_obj.get("username")
                if isinstance(sender_obj, dict)
                else getattr(sender_obj, "username", None)
            )
            s_bot = bool(
                sender_obj.get("is_bot", False)
                if isinstance(sender_obj, dict)
                else getattr(sender_obj, "bot", False)
            )
            sender_info = {
                "id": sid or (sender_obj.get("id") if isinstance(sender_obj, dict) else getattr(sender_obj, "id", None)),
                "name": format_entity_name(sender_obj),
                "username": s_user.lstrip("@") if s_user else None,
                "is_bot": s_bot,
            }
        else:
            sender_info = {
                "id": sid,
                "name": chat_title if sid == chat_id else (str(sid) if sid else "Channel/System"),
                "username": None,
                "is_bot": False,
            }

    reply_to_msg_id, topic_id, quote_text = _extract_reply_info(msg)
    reply_block: dict[str, Any] | None = None
    if reply_to_msg_id or topic_id or quote_text or reply_preview:
        reply_block = {
            "message_id": reply_to_msg_id,
            "topic_id": topic_id,
            "quote_text": quote_text,
            "preview": reply_preview,
        }

    fwd_block = _extract_forward_info(msg, fwd_sender_info=fwd_sender_info)

    media_obj = msg.get("media") if isinstance(msg, dict) else getattr(msg, "media", None)
    media_block, poll_block = _format_media(media_obj)
    if media_block and media_block.get("type") == "webpage":
        wp_url = (media_block.get("webpage") or {}).get("url")
        if wp_url:
            wp_key = _normalize_url_key(str(wp_url))
            existing_keys = {_normalize_url_key(link) for link in extracted["links"]}
            if wp_key and wp_key not in existing_keys:
                extracted["links"].append(str(wp_url).strip())

    reactions_raw = msg.get("reactions") if isinstance(msg, dict) else getattr(msg, "reactions", None)
    reactions_block = _format_reactions(reactions_raw)

    date_raw = msg.get("date") if isinstance(msg, dict) else getattr(msg, "date", None)
    edit_raw = msg.get("edit_date") if isinstance(msg, dict) else getattr(msg, "edit_date", None)
    grouped_id = msg.get("grouped_id") if isinstance(msg, dict) else getattr(msg, "grouped_id", None)
    views = msg.get("views") if isinstance(msg, dict) else getattr(msg, "views", None)
    forwards_count = msg.get("forwards") if isinstance(msg, dict) else getattr(msg, "forwards", None)

    return {
        "message_id": msg_id,
        "chat_id": int(chat_id),
        "chat_title": chat_title,
        "topic_id": topic_id,
        "date_utc": to_utc_iso(date_raw),
        "edit_date_utc": to_utc_iso(edit_raw),
        "sender": sender_info,
        "text": trunc_text,
        "text_truncated": was_truncated,
        "full_text_length": full_len,
        "links": extracted["links"],
        "cashtags": extracted["cashtags"],
        "hashtags": extracted["hashtags"],
        "mentions": extracted["mentions"],
        "reply_to": reply_block,
        "forward": fwd_block,
        "media": media_block,
        "poll": poll_block,
        "reactions": reactions_block,
        "buttons": buttons,
        "grouped_id": int(grouped_id) if grouped_id is not None else None,
        "views": int(views) if isinstance(views, int) else None,
        "forwards_count": int(forwards_count) if isinstance(forwards_count, int) else None,
        "permalink": build_message_permalink(
            chat_id=int(chat_id),
            message_id=msg_id,
            username=chat_username,
            topic_id=topic_id,
        ),
    }


def format_draft(
    draft: Any,
    *,
    chat_id: int,
    chat_title: str | None = None,
    chat_username: str | None = None,
    topic_id: int | None = None,
) -> dict[str, Any]:
    """Normalize a Telethon Draft or fake draft object."""
    if isinstance(draft, dict):
        text = str(draft.get("text") or draft.get("message") or "")
        reply_to = _normalize_positive_int(draft.get("reply_to_msg_id"))
        resolved_topic = _normalize_positive_int(topic_id if topic_id is not None else draft.get("topic_id"))
        return {
            "chat_id": int(chat_id),
            "chat_title": chat_title or draft.get("chat_title"),
            "chat_username": chat_username.lstrip("@") if chat_username else None,
            "text": text,
            "date_utc": to_utc_iso(draft.get("date_utc") or draft.get("date")),
            "reply_to_msg_id": reply_to,
            "topic_id": resolved_topic,
            "link_preview": bool(draft.get("link_preview", True)),
        }

    text = str(getattr(draft, "text", None) or getattr(draft, "raw_text", None) or getattr(draft, "message", "") or "")
    reply_msg_id = _normalize_positive_int(getattr(draft, "reply_to_msg_id", None))
    resolved_topic = _normalize_positive_int(topic_id if topic_id is not None else getattr(draft, "topic_id", None))
    reply_hdr = getattr(draft, "reply_to", None)
    if reply_hdr is not None and not isinstance(reply_hdr, int):
        if reply_msg_id is None:
            reply_msg_id = _normalize_positive_int(getattr(reply_hdr, "reply_to_msg_id", None))
        if resolved_topic is None:
            resolved_topic = _normalize_positive_int(
                getattr(reply_hdr, "top_msg_id", None) or getattr(reply_hdr, "reply_to_top_id", None)
            )

    link_preview = getattr(draft, "link_preview", None)
    if link_preview is None:
        link_preview = not bool(getattr(draft, "no_webpage", False))

    return {
        "chat_id": int(chat_id),
        "chat_title": chat_title,
        "chat_username": chat_username.lstrip("@") if chat_username else None,
        "text": text,
        "date_utc": to_utc_iso(getattr(draft, "date", None)),
        "reply_to_msg_id": reply_msg_id,
        "topic_id": resolved_topic,
        "link_preview": bool(link_preview),
    }
