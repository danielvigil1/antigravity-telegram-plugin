# Telegram Plugin Workflows & Recipes

Concrete multi-step patterns for inbox triage, market/catalyst research, forum catch-up, and safe communication.

---

## 1. Morning Folder Triage (Zero Read-Badge Mutation)

Goal: Summarize what moved overnight in high-signal folders without clearing Telegram unread markers.

1. Call `telegram_list_folders()` to identify active folders (for example `"Trading"`, `"Macro"`, `"Research"`).
2. Call `telegram_get_unread_summary(folder="Trading")` (adjust `max_chats` / `messages_per_chat` as needed).
3. For any high-priority message that looks like a reply or partial excerpt:
   - Call `telegram_get_message_thread(chat=..., message_id=...)` or `telegram_get_message_context(chat=..., message_id=...)`.
4. Present a grouped digest sorted by importance:
   - Chat title, sender, `date_utc` (plus `forward.orig_date_utc` if forwarded), key takeaways, reactions/forwards count, and `permalink`.
   - Remind the user if needed that unread counts in Telegram remain untouched.

---

## 2. Multi-Chat Ticker, Pair, or Contract Sweep (Local FTS5)

Goal: Search across many channels and groups for symbols like `$BTC`, `HYPE/USDC`, `0x1234...`, or multi-word catalysts without triggering Telegram `FloodWaitError`.

1. Check index freshness via `telegram_index_stats()` (or `telegram_status()`).
2. Run `telegram_sync_index(folder="Research", days=7, limit_per_chat=200)` (or omit `folder` to sync all policy-allowed chats).
3. Run fast local searches via `telegram_search_index`:
   - Cashtag / symbol: `query='$BTC'`
   - Trading pair: `query='"HYPE/USDC"'`
   - Contract address / exact string: `query='"0x..."'`
   - Date window: pass `since` and `until` (`YYYY-MM-DD` or ISO-8601 UTC `2026-01-15T00:00:00Z`), plus optional `has_media` or `has_links`.
4. For the strongest hits, inspect surrounding chatter via `telegram_get_message_context` and verify whether any forwarded callout was already old (`forward.orig_date_utc` vs `date_utc`).

---

## 3. Forum Supergroup Topic Catch-Up

Goal: Catch up on a busy community or protocol supergroup organized into topics.

1. Call `telegram_list_forum_topics(chat="<chat_id_or_username>")` to see active topics, `topic_id`, `unread_count`, and `closed`/`pinned` status.
2. Focus only on relevant topics:
   - Call `telegram_get_messages(chat=..., topic_id=...)` or `telegram_get_message_thread(chat=..., message_id=...)` (and/or sync & search with `telegram_search_index`).
3. Summarize per topic with direct topic-scoped `t.me` permalinks (`https://t.me/<user>/<topic_id>/<msg_id>` or `https://t.me/c/<id>/<topic_id>/<msg_id>`).

---

## 4. Chart, Screenshot, and PDF Due-Diligence

Goal: Read research decks, governance PDFs, or shared chart screenshots attached to Telegram messages.

1. Locate the message with a `media` block (`photo`, `document`, `mime_type: "application/pdf"`, etc.).
2. Call `telegram_download_media(chat=..., message_id=...)` without specifying `output_path` so it downloads cleanly into `~/.config/antigravity-telegram/downloads/` under policy size limits (`max_media_download_mb`).
3. Read the returned `path` using local file/document inspection tools.
4. Quote exact figures from the chart/PDF alongside the source message's `chat_title`, `sender`, `date_utc`, and `permalink`.

---

## 5. `t.me` Link Expansion & Verification

Goal: Inspect a Telegram link shared in notes, Slack, or emails.

1. Call `telegram_get_message_by_link(url="https://t.me/...")` — supports public links (`t.me/channel/123`), topic links (`t.me/group/45/678` or `?thread=45`), and private channel/group links (`t.me/c/1234567890/123`).
2. Inspect `forward` metadata to trace whether it is original or forwarded, and fetch context with `telegram_get_message_context` if the linked message replies to an earlier claim.

---

## 6. Recommended Safety Policy Profiles

Users configure safety mode and scoping via `telegram-ctl config` in their terminal:

- **Maximum lockdown (`read_only` + folder/chat allowlist)**:
  ```sh
  telegram-ctl config --mode read_only --allow-folder "Research" --include-dms false
  ```
- **Default daily driver (`read_and_draft` — read + cloud drafts, zero sending)**:
  ```sh
  telegram-ctl config --mode read_and_draft --deny-chat "@noisy_channel"
  ```
- **Tightly scoped send (`read_draft_and_send` + `send_allowlist`)**:
  ```sh
  telegram-ctl config --mode read_draft_and_send --send-allow me --send-allow -1001234567890
  ```
  Even in `read_draft_and_send` mode, only chats matching `send_allowlist` can receive sent messages; every other chat remains draft-only.
