"""Tests for message, entity, forward, media, reaction, and chat formatting."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

from telethon.tl import types as tl_types

from telegram_mcp.formatting import format_chat, format_draft, format_message, format_topic


def test_format_message_utf16_entities_forward_and_reactions() -> None:
    emoji_prefix = "🚀 "
    text = f"{emoji_prefix}Alert on $BTC and HYPE/USDC — read report"
    # UTF-16 offset for "report"
    report_utf16_offset = len(f"{emoji_prefix}Alert on $BTC and HYPE/USDC — read ".encode("utf-16-le")) // 2
    class FakeTextUrl:
        def __init__(self, offset: int, length: int, url: str) -> None:
            self.offset = offset
            self.length = length
            self.url = url

    FakeTextUrl.__name__ = "MessageEntityTextUrl"
    entities = [FakeTextUrl(report_utf16_offset, len("report"), "https://research.example.com/btc-catalyst")]

    class FakeReaction:
        def __init__(self, emoticon: str) -> None:
            self.emoticon = emoticon

    class FakeReactionCount:
        def __init__(self, emoticon: str, count: int) -> None:
            self.reaction = FakeReaction(emoticon)
            self.count = count

    doc_attr_cls = type("DocumentAttributeFilename", (), {})
    attr = doc_attr_cls()
    attr.file_name = "btc_memo.pdf"

    media_cls = type("MessageMediaDocument", (), {})
    media_obj = media_cls()
    media_obj.document = SimpleNamespace(
        mime_type="application/pdf",
        size=102400,
        attributes=[attr],
    )

    msg = SimpleNamespace(
        id=901,
        date=datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
        edit_date=None,
        message=text,
        entities=entities,
        sender=SimpleNamespace(id=42, first_name="Alice", last_name="Desk", username="alice_desk", bot=False),
        sender_id=42,
        reply_to=SimpleNamespace(reply_to_msg_id=899, reply_to_top_id=12, forum_topic=True, quote_text="$BTC"),
        fwd_from=SimpleNamespace(
            from_name="Macro Wire",
            from_id=SimpleNamespace(channel_id=987654),
            channel_post=77,
            date=datetime(2026, 12, 9, 8, 30, tzinfo=UTC),
        ),
        media=media_obj,
        reactions=SimpleNamespace(results=[FakeReactionCount("🔥", 7), FakeReactionCount("👍", 3)]),
        grouped_id=None,
        views=1500,
        forwards=42,
    )

    formatted = format_message(
        msg,
        chat_id=-10011223344,
        chat_title="Trading Desk",
        chat_username="trading_desk_public",
        max_chars=2000,
    )

    assert formatted["message_id"] == 901
    assert formatted["topic_id"] == 12
    assert formatted["date_utc"] == "2026-12-09T10:00:00Z"
    assert formatted["forward"]["orig_date_utc"] == "2026-12-09T08:30:00Z"
    assert formatted["forward"]["from_id"] == -1000000987654
    assert "$BTC" in formatted["cashtags"]
    assert "https://research.example.com/btc-catalyst" in formatted["links"]
    assert formatted["media"]["type"] == "document"
    assert formatted["media"]["filename"] == "btc_memo.pdf"
    assert formatted["reactions"] == [{"emoji": "🔥", "count": 7}, {"emoji": "👍", "count": 3}]
    assert formatted["permalink"] == "https://t.me/trading_desk_public/12/901"


def test_format_chat_topic_and_draft() -> None:
    chat = format_chat(
        {
            "chat_id": -100555,
            "title": "Macro Forum",
            "username": "@macro_forum",
            "chat_type": "forum",
            "unread_count": 4,
            "archived": False,
        },
        folder_names=["Trading"],
    )
    assert chat["chat_id"] == -100555
    assert chat["username"] == "macro_forum"
    assert chat["folders"] == ["Trading"]
    assert chat["is_forum"] is True

    topic = format_topic(
        SimpleNamespace(id=12, title="Perps", unread_count=2, top_message=900, closed=False, pinned=True, date=None)
    )
    assert topic["topic_id"] == 12
    assert topic["pinned"] is True

    draft = format_draft(
        SimpleNamespace(text="Drafting $BTC thesis", date=None, reply_to_msg_id=50, no_webpage=True),
        chat_id=-100555,
        chat_title="Macro Forum",
    )
    assert draft["text"] == "Drafting $BTC thesis"
    assert draft["link_preview"] is False
    assert draft["reply_to_msg_id"] == 50


def test_progressive_photo_webpage_and_non_forum_reply_formatting() -> None:
    # PhotoSizeProgressive + PhotoCachedSize + non-forum reply_to_top_id should not invent topic_id
    prog_cls = type("PhotoSizeProgressive", (), {})
    prog = prog_cls()
    prog.sizes = [1200, 8400, 42000]

    cached_cls = type("PhotoCachedSize", (), {})
    cached = cached_cls()
    cached.bytes = b"thumb"

    media_photo_cls = type("MessageMediaPhoto", (), {})
    media_photo = media_photo_cls()
    media_photo.photo = SimpleNamespace(id=777, sizes=[cached, prog])

    msg_photo = SimpleNamespace(
        id=10,
        date=datetime(2026, 12, 9, 12, 0, tzinfo=UTC),
        message="Chart attached",
        sender=SimpleNamespace(id=1, first_name="A", last_name=None, username="a_user", bot=False),
        reply_to=SimpleNamespace(reply_to_msg_id=5, reply_to_top_id=1, forum_topic=False, quote_text=None),
        media=media_photo,
    )
    formatted_photo = format_message(msg_photo, chat_id=-1000000987654)
    assert formatted_photo["media"]["type"] == "photo"
    assert formatted_photo["media"]["size_bytes"] == 42000
    assert formatted_photo["media"]["downloadable"] is True
    assert formatted_photo["topic_id"] is None
    assert formatted_photo["permalink"] == "https://t.me/c/987654/10"

    # Bare webpage without photo/document should mark downloadable=False
    wp_cls = type("MessageMediaWebPage", (), {})
    wp_media = wp_cls()
    wp_media.webpage = SimpleNamespace(
        url="https://example.com",
        title="Example",
        site_name="Example",
        description="Summary",
        photo=None,
        document=None,
    )
    msg_wp = SimpleNamespace(
        id=11,
        date=datetime(2026, 12, 9, 12, 5, tzinfo=UTC),
        message="https://example.com",
        sender=SimpleNamespace(id=1, first_name="A", last_name=None, username="a_user", bot=False),
        media=wp_media,
    )
    formatted_wp = format_message(msg_wp, chat_id=-1000000987654)
    assert formatted_wp["media"]["type"] == "webpage"
    assert formatted_wp["media"]["downloadable"] is False


def test_url_trailing_punctuation_cleanup_and_dedupe() -> None:
    text = (
        "Check https://t.me/c/1234567890/321, (https://example.com/path). "
        "and https://en.wikipedia.org/wiki/Foo_(bar)."
    )
    url_cls = type("MessageEntityUrl", (), {})
    ent = url_cls()
    ent.offset = text.index("https://t.me/")
    ent.length = len("https://t.me/c/1234567890/321")

    msg = SimpleNamespace(
        id=201,
        date=datetime(2026, 12, 9, 13, 0, tzinfo=UTC),
        message=text,
        entities=[ent],
        sender=SimpleNamespace(id=1, first_name="A", last_name=None, username="a_user", bot=False),
    )
    formatted = format_message(msg, chat_id=-1000000987654)
    assert formatted["links"] == [
        "https://t.me/c/1234567890/321",
        "https://example.com/path",
        "https://en.wikipedia.org/wiki/Foo_(bar)",
    ]


def test_rich_message_rendering_and_entities() -> None:
    rich = tl_types.RichMessage(
        blocks=[
            tl_types.PageBlockThinking(text=tl_types.TextPlain(text="Checking catalysts...")),
            tl_types.PageBlockHeading2(text=tl_types.TextPlain(text="Market Summary")),
            tl_types.PageBlockParagraph(
                text=tl_types.TextConcat(
                    texts=[
                        tl_types.TextBold(text=tl_types.TextCashtag(text=tl_types.TextPlain(text="$BTC"))),
                        tl_types.TextPlain(text=" holds steady; see "),
                        tl_types.TextUrl(
                            text=tl_types.TextPlain(text="primary note"),
                            url="https://research.example.com/note",
                            webpage_id=0,
                        ),
                        tl_types.TextPlain(text=" and "),
                        tl_types.TextBold(
                            text=tl_types.TextUrl(
                                text=tl_types.TextPlain(text="bold link"),
                                url="https://research.example.com/bold-link",
                                webpage_id=0,
                            )
                        ),
                        tl_types.TextPlain(text="."),
                    ]
                )
            ),
            tl_types.PageBlockList(
                items=[
                    tl_types.PageListItemText(
                        text=tl_types.TextPlain(text="Verify funding"),
                        checkbox=True,
                        checked=True,
                    ),
                    tl_types.PageListItemText(
                        text=tl_types.TextPlain(text="Watch close"),
                        checkbox=True,
                        checked=False,
                    ),
                ]
            ),
            tl_types.PageBlockTable(
                title=tl_types.TextPlain(text="Snapshot"),
                rows=[
                    tl_types.PageTableRow(
                        cells=[
                            tl_types.PageTableCell(header=True, text=tl_types.TextPlain(text="Asset")),
                            tl_types.PageTableCell(header=True, text=tl_types.TextPlain(text="Bias")),
                        ]
                    ),
                    tl_types.PageTableRow(
                        cells=[
                            tl_types.PageTableCell(text=tl_types.TextPlain(text="BTC")),
                            tl_types.PageTableCell(text=tl_types.TextPlain(text="Neutral | Flat")),
                        ]
                    ),
                ],
            ),
            tl_types.PageBlockPreformatted(
                text=tl_types.TextPlain(text="signal = 0.0"),
                language="python",
            ),
            tl_types.PageBlockDetails(
                title=tl_types.TextPlain(text="Evidence"),
                blocks=[
                    tl_types.PageBlockParagraph(text=tl_types.TextPlain(text="Tape unchanged.")),
                ],
                open=True,
            ),
            tl_types.PageBlockButtonRow(
                buttons=[
                    tl_types.PageButton(
                        text=tl_types.TextPlain(text="Open Dashboard"),
                        type=tl_types.InlineButtonTypeUrl(url="https://dash.example.com/run/1"),
                    )
                ]
            ),
        ],
        photos=[],
        documents=[],
    )

    msg = tl_types.Message(
        id=5001,
        peer_id=tl_types.PeerChannel(channel_id=987654),
        date=datetime(2026, 12, 9, 10, 41, 1, tzinfo=UTC),
        message="",
        from_id=tl_types.PeerUser(user_id=99),
        rich_message=rich,
    )
    formatted = format_message(
        msg,
        chat_id=-1000000987654,
        sender_info={"id": 99, "name": "Research Bot", "username": "research_bot", "is_bot": True},
    )

    text = formatted["text"]
    assert "> [Thinking]" in text
    assert "## Market Summary" in text
    assert "**$BTC** holds steady; see [primary note](https://research.example.com/note) and **[bold link](https://research.example.com/bold-link)**." in text
    assert "- [x] Verify funding" in text
    assert "- [ ] Watch close" in text
    assert "| Asset | Bias |" in text
    assert "| BTC | Neutral \\| Flat |" in text
    assert "```python\nsignal = 0.0\n```" in text
    assert "**Evidence**\nTape unchanged." in text
    assert formatted["cashtags"] == ["$BTC"]
    assert formatted["links"] == [
        "https://research.example.com/note",
        "https://research.example.com/bold-link",
        "https://dash.example.com/run/1",
    ]
    assert formatted["buttons"] == [
        {"text": "Open Dashboard", "type": "url", "url": "https://dash.example.com/run/1"}
    ]


def test_reply_inline_markup_buttons_extracted() -> None:
    markup = tl_types.ReplyInlineMarkup(
        rows=[
            tl_types.KeyboardInlineButtonRow(
                buttons=[
                    tl_types.KeyboardInlineButton(
                        text="Open Post",
                        type=tl_types.InlineButtonTypeUrl(url="https://x.com/user/status/123"),
                    ),
                    tl_types.KeyboardInlineButton(
                        text="Mini App",
                        type=tl_types.InlineButtonTypeWebView(url="https://app.example.com/view"),
                    ),
                    tl_types.KeyboardInlineButton(
                        text="Copy ID",
                        type=tl_types.InlineButtonTypeCopy(copy_text="RUN-42"),
                    ),
                    tl_types.KeyboardInlineButton(
                        text="Refresh",
                        type=tl_types.InlineButtonTypeCallback(data=b"refresh"),
                    ),
                ]
            )
        ]
    )
    msg = tl_types.Message(
        id=5002,
        peer_id=tl_types.PeerChannel(channel_id=987654),
        date=datetime(2026, 12, 9, 13, 5, tzinfo=UTC),
        message="Bot card",
        from_id=tl_types.PeerUser(user_id=99),
        reply_markup=markup,
    )
    formatted = format_message(msg, chat_id=-1000000987654)
    assert formatted["buttons"] == [
        {"text": "Open Post", "type": "url", "url": "https://x.com/user/status/123"},
        {"text": "Mini App", "type": "webview", "url": "https://app.example.com/view"},
        {"text": "Copy ID", "type": "copy", "copy_text": "RUN-42"},
        {"text": "Refresh", "type": "callback"},
    ]
    assert formatted["links"] == [
        "https://x.com/user/status/123",
        "https://app.example.com/view",
    ]


def test_rich_message_deep_nesting_terminates_cleanly() -> None:
    leaf = tl_types.PageBlockParagraph(text=tl_types.TextPlain(text="deep leaf"))
    node: tl_types.TypePageBlock = leaf
    for idx in range(35):
        node = tl_types.PageBlockDetails(
            title=tl_types.TextPlain(text=f"Level {idx}"),
            blocks=[node],
            open=True,
        )
    rich = tl_types.RichMessage(blocks=[node], photos=[], documents=[])
    msg = tl_types.Message(
        id=5003,
        peer_id=tl_types.PeerChannel(channel_id=987654),
        date=datetime(2026, 12, 9, 13, 10, tzinfo=UTC),
        message="",
        from_id=tl_types.PeerUser(user_id=99),
        rich_message=rich,
    )
    formatted = format_message(msg, chat_id=-1000000987654)
    assert "**Level 34**" in formatted["text"]
    assert "deep leaf" not in formatted["text"]


def test_format_draft_normalizes_zero_ids_and_webpage_url_dedupe() -> None:
    # reply_to_msg_id=0 and non-positive topic_id normalize to None while preserving topic_id=30
    dict_draft = format_draft(
        {
            "text": "Forum draft",
            "reply_to_msg_id": 0,
            "topic_id": 30,
            "link_preview": True,
        },
        chat_id=-100987654,
        chat_title="Forum",
    )
    assert dict_draft["reply_to_msg_id"] is None
    assert dict_draft["topic_id"] == 30

    tl_draft = format_draft(
        tl_types.DraftMessage(
            message="Topic draft",
            date=datetime(2026, 12, 9, 13, 24, 35, tzinfo=UTC),
            reply_to=tl_types.InputReplyToMessage(reply_to_msg_id=0, top_msg_id=30),
            no_webpage=False,
        ),
        chat_id=-100987654,
        chat_title="Forum",
    )
    assert tl_draft["reply_to_msg_id"] is None
    assert tl_draft["topic_id"] == 30

    # Webpage URL deduplication ignores trailing '/' and '#fragment' differences
    wp_slash = type("MessageMediaWebPage", (), {})()
    wp_slash.webpage = SimpleNamespace(
        url="https://example.com/explained",
        title="Explained",
        site_name="Example",
        description=None,
        photo=None,
        document=None,
    )
    msg_slash = SimpleNamespace(
        id=501,
        date=datetime(2026, 12, 9, 13, 0, tzinfo=UTC),
        message="Read https://example.com/explained/",
        sender=SimpleNamespace(id=1, first_name="A", last_name=None, username="a_user", bot=False),
        media=wp_slash,
    )
    assert format_message(msg_slash, chat_id=-1000000987654)["links"] == [
        "https://example.com/explained/"
    ]

    wp_frag = type("MessageMediaWebPage", (), {})()
    wp_frag.webpage = SimpleNamespace(
        url="https://docs.example.com/sheet/edit?gid=1",
        title="Sheet",
        site_name="Docs",
        description=None,
        photo=None,
        document=None,
    )
    msg_frag = SimpleNamespace(
        id=502,
        date=datetime(2026, 12, 9, 13, 1, tzinfo=UTC),
        message="Sheet: https://docs.example.com/sheet/edit?gid=1#gid=1",
        sender=SimpleNamespace(id=1, first_name="A", last_name=None, username="a_user", bot=False),
        media=wp_frag,
    )
    assert format_message(msg_frag, chat_id=-1000000987654)["links"] == [
        "https://docs.example.com/sheet/edit?gid=1#gid=1"
    ]
