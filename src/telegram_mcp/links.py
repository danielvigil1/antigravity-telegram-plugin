"""Parse and build Telegram deep links (`t.me/...`)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

_CHANNEL_ID_OFFSET = 1_000_000_000_000
_VALID_HOSTS = frozenset({"t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog"})
_USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
_RESERVED_SEGMENTS = frozenset(
    {
        "joinchat",
        "addstickers",
        "addemoji",
        "addtheme",
        "addlist",
        "proxy",
        "socks",
        "share",
        "iv",
        "login",
        "contact",
        "confirmphone",
        "bg",
        "nft",
        "boost",
        "s",
    }
)


@dataclass(frozen=True)
class ParsedTelegramLink:
    kind: str  # public_message | public_topic_message | private_message | private_topic_message | public_chat
    username: str | None = None
    internal_channel_id: int | None = None
    chat_id: int | None = None
    message_id: int | None = None
    topic_id: int | None = None
    comment_id: int | None = None


def _parse_optional_positive_int(raw: str | None) -> int | None:
    if raw is None:
        return None
    if not re.fullmatch(r"\d+", raw):
        return None
    val = int(raw)
    return val if val > 0 else None


def parse_telegram_link(url: str) -> ParsedTelegramLink:
    """Parse a Telegram `t.me` / `telegram.me` URL into chat, topic, and message IDs."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Telegram link must be a non-empty URL string.")

    raw = url.strip()
    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)
    host = (parsed.hostname or "").casefold()
    if host not in _VALID_HOSTS:
        raise ValueError(f"Unsupported Telegram URL host: {parsed.hostname!r}")

    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        raise ValueError("Telegram URL is missing a chat or message path.")

    qs = parse_qs(parsed.query)
    topic_qs = _parse_optional_positive_int((qs.get("thread") or [None])[0])
    comment_qs = _parse_optional_positive_int((qs.get("comment") or [None])[0])

    first = segments[0]
    if first.startswith("+") or first.casefold() in _RESERVED_SEGMENTS:
        raise ValueError(f"Telegram link type '{first}' is not a direct chat or message link.")

    # Private supergroup/channel: https://t.me/c/<internal_id>/<msg_id> or /c/<internal_id>/<topic_id>/<msg_id>
    if first == "c":
        if len(segments) < 3:
            raise ValueError("Private channel link must include internal channel ID and message ID.")
        internal_id = _parse_optional_positive_int(segments[1])
        if internal_id is None:
            raise ValueError(f"Invalid private channel ID in link: {segments[1]!r}")
        chat_id = -(_CHANNEL_ID_OFFSET + internal_id)

        if len(segments) == 3:
            msg_id = _parse_optional_positive_int(segments[2])
            if msg_id is None:
                raise ValueError(f"Invalid message ID in link: {segments[2]!r}")
            return ParsedTelegramLink(
                kind="private_topic_message" if topic_qs else "private_message",
                internal_channel_id=internal_id,
                chat_id=chat_id,
                message_id=msg_id,
                topic_id=topic_qs,
                comment_id=comment_qs,
            )

        if len(segments) == 4:
            topic_id = _parse_optional_positive_int(segments[2])
            msg_id = _parse_optional_positive_int(segments[3])
            if topic_id is None or msg_id is None:
                raise ValueError(f"Invalid topic/message IDs in link: {parsed.path!r}")
            return ParsedTelegramLink(
                kind="private_topic_message",
                internal_channel_id=internal_id,
                chat_id=chat_id,
                message_id=msg_id,
                topic_id=topic_id,
                comment_id=comment_qs,
            )

        raise ValueError(f"Unexpected extra path segments in private Telegram link: {parsed.path!r}")

    # Public chat / message: https://t.me/<username>[/<msg_id> | /<topic_id>/<msg_id>]
    if not _USERNAME_RE.fullmatch(first):
        raise ValueError(f"Invalid Telegram username in link: {first!r}")

    username = first
    if len(segments) == 1:
        return ParsedTelegramLink(
            kind="public_chat",
            username=username,
            topic_id=topic_qs,
            comment_id=comment_qs,
        )

    if len(segments) == 2:
        msg_id = _parse_optional_positive_int(segments[1])
        if msg_id is None:
            raise ValueError(f"Invalid message ID in link: {segments[1]!r}")
        return ParsedTelegramLink(
            kind="public_topic_message" if topic_qs else "public_message",
            username=username,
            message_id=msg_id,
            topic_id=topic_qs,
            comment_id=comment_qs,
        )

    if len(segments) == 3:
        topic_id = _parse_optional_positive_int(segments[1])
        msg_id = _parse_optional_positive_int(segments[2])
        if topic_id is None or msg_id is None:
            raise ValueError(f"Invalid topic/message IDs in link: {parsed.path!r}")
        return ParsedTelegramLink(
            kind="public_topic_message",
            username=username,
            message_id=msg_id,
            topic_id=topic_id,
            comment_id=comment_qs,
        )

    raise ValueError(f"Unexpected extra path segments in Telegram link: {parsed.path!r}")


def build_message_permalink(
    chat_id: int,
    message_id: int,
    username: str | None = None,
    topic_id: int | None = None,
) -> str | None:
    """Build a clickable `https://t.me/...` URL for channel/supergroup/forum messages."""
    if message_id <= 0:
        return None

    chat_str = str(chat_id)
    if chat_id < -_CHANNEL_ID_OFFSET:
        internal_id = str(abs(chat_id) - _CHANNEL_ID_OFFSET)
    elif chat_str.startswith("-100") and len(chat_str) > 4:
        internal_id = chat_str[4:]
    else:
        return None

    clean_user = username.lstrip("@").strip() if username else ""
    if clean_user:
        if topic_id and topic_id > 0:
            return f"https://t.me/{clean_user}/{topic_id}/{message_id}"
        return f"https://t.me/{clean_user}/{message_id}"

    if topic_id and topic_id > 0:
        return f"https://t.me/c/{internal_id}/{topic_id}/{message_id}"
    return f"https://t.me/c/{internal_id}/{message_id}"
