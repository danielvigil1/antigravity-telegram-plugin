"""Tests for Telegram deep-link parsing and permalink generation."""

from __future__ import annotations

import pytest

from telegram_mcp.links import build_message_permalink, parse_telegram_link


def test_parse_public_message_link() -> None:
    parsed = parse_telegram_link("https://t.me/crypto_desk/1420")
    assert parsed.kind == "public_message"
    assert parsed.username == "crypto_desk"
    assert parsed.message_id == 1420
    assert parsed.topic_id is None
    assert parsed.chat_id is None


def test_parse_public_topic_message_link() -> None:
    parsed = parse_telegram_link("https://t.me/macro_forum/42/999?single")
    assert parsed.kind == "public_topic_message"
    assert parsed.username == "macro_forum"
    assert parsed.topic_id == 42
    assert parsed.message_id == 999


def test_parse_private_channel_link() -> None:
    parsed = parse_telegram_link("https://t.me/c/2147483647/512")
    assert parsed.kind == "private_message"
    assert parsed.internal_channel_id == 2147483647
    assert parsed.chat_id == -1002147483647
    assert parsed.message_id == 512
    assert parsed.topic_id is None


def test_parse_private_topic_link_and_thread_query() -> None:
    parsed_path = parse_telegram_link("https://t.me/c/1987654321/17/888")
    assert parsed_path.kind == "private_topic_message"
    assert parsed_path.chat_id == -1001987654321
    assert parsed_path.topic_id == 17
    assert parsed_path.message_id == 888

    parsed_qs = parse_telegram_link("https://telegram.me/c/1987654321/888?thread=17&comment=45")
    assert parsed_qs.kind == "private_topic_message"
    assert parsed_qs.topic_id == 17
    assert parsed_qs.comment_id == 45
    assert parsed_qs.message_id == 888


def test_parse_public_chat_and_bare_scheme() -> None:
    parsed = parse_telegram_link("t.me/alpha_wire")
    assert parsed.kind == "public_chat"
    assert parsed.username == "alpha_wire"
    assert parsed.message_id is None


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "https://example.com/user/123",
        "https://t.me/+AbCdEfGhIjK",
        "https://t.me/joinchat/AbCdEf",
        "https://t.me/c/notanint/10",
        "https://t.me/c/12345",
        "https://t.me/user/notanumber",
    ],
)
def test_parse_invalid_links_rejected(bad_url: str) -> None:
    with pytest.raises(ValueError):
        parse_telegram_link(bad_url)


def test_build_message_permalink() -> None:
    assert (
        build_message_permalink(-1001234567890, 55, username="@AlphaFeed")
        == "https://t.me/AlphaFeed/55"
    )
    assert (
        build_message_permalink(-1001234567890, 55, username="AlphaFeed", topic_id=9)
        == "https://t.me/AlphaFeed/9/55"
    )
    assert (
        build_message_permalink(-1001234567890, 55, username=None)
        == "https://t.me/c/1234567890/55"
    )
    assert (
        build_message_permalink(-1001234567890, 55, username=None, topic_id=9)
        == "https://t.me/c/1234567890/9/55"
    )
    assert build_message_permalink(1234567, 55, username=None) is None
    assert build_message_permalink(1234567, 55, username="alice_dm") is None
    assert build_message_permalink(-98765432, 55, username="basic_grp") is None

    # Canonical small channel ID (< 10^9) zero-padding parity with Telethon get_peer_id
    parsed_small = parse_telegram_link("https://t.me/c/987654/77")
    assert parsed_small.chat_id == -1000000987654
    assert build_message_permalink(-1000000987654, 77, username=None) == "https://t.me/c/987654/77"
