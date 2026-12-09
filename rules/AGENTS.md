# Telegram Plugin Rules

- Use the `telegram_*` MCP tools to read, search, index, download media from, and draft messages in Telegram rather than asking the user to copy-paste messages or switch to a browser or desktop client.
- Never read, inspect, print, or log `~/.config/antigravity-telegram/credentials.json`, `~/.config/antigravity-telegram/telegram.session*`, API hashes, phone numbers, or 2FA passwords.
- Reading via `telegram_*` never calls `read_history` / `send_read_acknowledge` and never clears Telegram unread badges. Never claim a message was marked as read.
- Respect the active local safety mode (`read_only`, `read_and_draft`, `read_draft_and_send`) and chat allow/deny filters in `policy.json`. Never edit `policy.json` or attempt to bypass a denied chat or folder without explicit user instruction.
- Prefer `telegram_save_draft` when preparing replies so the user can review and send from their own Telegram client. Never call `telegram_send_message` unless the user explicitly confirmed both the exact recipient and the message text (or explicitly requested sending in the current turn).
- Preserve exact provenance when summarizing or quoting messages: attach the chat title, sender, UTC timestamp, and `t.me` permalink when available. For forwarded messages, keep timestamps distinct by reporting both `forward.orig_date_utc` (original post time) and `date_utc` (when it was forwarded into the chat).
- If any tool returns `not_authenticated`, stop retrying immediately and tell the user to run `telegram-ctl login --qr` in their terminal.
