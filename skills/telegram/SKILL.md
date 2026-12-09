---
name: telegram
description: Read, triage, search (live MTProto and local FTS5 archive), reconstruct threads/topics, download attachments, and stage safe drafts in Telegram via the local telegram_* MCP tools. Use whenever the user asks to check Telegram, triage unread messages, search chats or tickers, inspect t.me links, download shared charts/PDFs, or draft a reply.
---

# Telegram

Use the local `telegram_*` MCP server to work with Telegram safely, deterministically, and without clearing unread badges.

## 1. Check Status First on Errors or Setup Questions

Call `telegram_status` whenever:
- A tool returns `not_authenticated`, `configuration_error`, or `policy_violation`.
- You need to verify the active safety mode (`read_only`, `read_and_draft`, `read_draft_and_send`), chat/folder allow-deny filters, or local FTS5 index coverage before running a broad search.

If `telegram_status` reports `not_authenticated`, stop retrying and instruct the user to run `telegram-ctl login --qr` in their terminal.

## 2. Folder-First Inbox & Desk Triage

Avoid scanning every chat indiscriminately when folders exist:
1. Call `telegram_list_folders` to see the user's Telegram folders (e.g., trading desks, alpha groups, research, alerts) and visible counts.
2. Call `telegram_get_unread_summary(folder=...)` for targeted triage. Remember that reading never marks messages as read on Telegram.
3. Use `telegram_list_chats` (with `folder`, `chat_type`, `unread_only`, `query`) to find exact chats, `telegram_get_chat_info` to check metadata and effective draft/send policy permissions, and `telegram_get_messages` or `telegram_get_pinned_messages` to inspect a chat without pulling large histories blindly.

## 3. Live MTProto Search vs. Local FTS5 Archive Search

Choose the right search path for the query:
- **Live server search (`telegram_search_messages`)**: Best for exact single-chat or forum-topic (`topic_id`, when `chat` is specified) keyword lookups or checking the latest live messages without syncing first. Telegram's server search tokenizes on punctuation and struggles with symbols and multi-chat sweeps.
- **Local FTS5 archive (`telegram_sync_index` -> `telegram_search_index`)**: Best for fast multi-chat/folder sweeps, cashtags (`$BTC`, `$ETH`), trading pairs (`HYPE/USDC`), contract addresses (`0x...`), and date-bounded research (`since` / `until`).
  - Check existing archive coverage first with `telegram_index_stats` (or `telegram_status`).
  - Sync incrementally first (`telegram_sync_index`) for the relevant `folder` or `chat`, then run one or more `telegram_search_index` queries locally in milliseconds without hitting Telegram rate limits.
  - Note that `telegram_search_index` enforces the same local `policy.json` allow/deny rules at query time.

## 4. Thread, Forum Topic, and Link Reconstruction

Never summarize an isolated reply without context when the discussion matters:
- **Surrounding messages**: Use `telegram_get_message_context` to inspect messages immediately before and after a hit.
- **Reply chains**: Use `telegram_get_message_thread` to walk the reply thread attached to a key message.
- **Forum supergroups**: Use `telegram_list_forum_topics` first, then scope reads or thread pulls by `topic_id`.
- **Direct links**: When given a `https://t.me/...` or `t.me/c/...` URL, call `telegram_get_message_by_link` (and follow up with `telegram_get_message_context` or `telegram_get_message_thread` if it is part of a discussion).

## 5. Charts, PDFs, Rich Bot Outputs, and Media Attachments

When a relevant message includes an image, chart screenshot, PDF report, or file (`media` block present):
1. Call `telegram_download_media` (omitting `output_path` saves cleanly inside the protected downloads directory).
2. Inspect the saved local file with your file-reading tools so you analyze the actual chart or document instead of guessing from captions alone.
3. For bot cards or rich reports, inspect `buttons` (for interactive links/actions) alongside `text` and `links`.

## 6. Provenance and Timestamp Hygiene

- Always cite the **chat title**, **sender name/username**, **UTC timestamp**, and **`permalink` (`https://t.me/...`)** when reporting findings.
- Keep forwarded timestamps strictly separate:
  - `forward.orig_date_utc`: when the original source posted the message.
  - `date_utc`: when it was forwarded into the chat you read.
  - Never present a stale forward as breaking live news.
- Use `reactions` and `forwards_count` as engagement/signal indicators alongside `views` (when available on channel posts).

## 7. Safe Drafting vs. Sending

- Default to **`telegram_save_draft`** (and inspect existing drafts via `telegram_list_drafts`): drafts sync directly to the user's Telegram client input box (including `reply_to_msg_id` / `topic_id`) without sending anything. Pass `clear=True` to clear an active draft in that chat or topic.
- Only call **`telegram_send_message`** if:
  1. `telegram_status` (or `telegram_get_chat_info`) shows `mode == "read_draft_and_send"` (and target is permitted by `send_allowlist` if configured), AND
  2. The user explicitly confirmed the exact recipient and exact message text (or explicitly asked to send in that turn).

For concrete desk & research recipes, see [references/workflows.md](references/workflows.md).
