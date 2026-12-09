# Antigravity Telegram Plugin (`antigravity-telegram-mcp`)

A local, security-first Telegram MTProto MCP server, CLI (`telegram-ctl`), rule set, and skill for **Antigravity** (and compatible MCP clients such as Claude Code, Codex, and Cursor).

Read messages, triage folders, search live or across a local SQLite FTS5 archive, reconstruct reply threads and forum topics, download charts/PDFs safely, and stage Telegram cloud drafts — **without marking messages as read**.

---

## Key Capabilities

- **Zero read-state mutation**: Never calls `read_history` or `send_read_acknowledge`; unread badges stay untouched.
- **Fail-closed safety modes**: Defaults to `read_and_draft` (reads + Telegram cloud drafts only; sending disabled). Supports strict `read_only` or tightly scoped `read_draft_and_send` with `send_allowlist`.
- **Chat & folder scoping**: Filter visibility with `allow_folders`, `allow_chats`, `deny_chats`, and chat-type toggles (`include_dms`, `include_bots`, `include_groups`, `include_channels`, `include_archived`).
- **Fast local SQLite + FTS5 archive**: Incremental `sync` indexes messages locally with `unicode61 tokenchars '$@#_-/'`, making cashtag (`$BTC`), pair (`HYPE/USDC`), and contract (`0x...`) searches instantaneous and offline-capable.
- **Thread, discussion & forum awareness**: Reconstructs reply chains, channel discussion threads, and forum supergroup topics, and resolves `https://t.me/...` and `t.me/c/...` links.
- **Safe media downloads**: Enforces `max_media_download_mb`, strips path traversal, and blocks writes outside `downloads/` or into protected directories.
- **Rich bot & inline-button parsing**: Renders Telegram `RichMessage` `PageBlock`s (tables, headings, collapsible details, code blocks, quote blocks) into Markdown and extracts inline keyboard `buttons` and embedded URLs cleanly.
- **Zero-stdout-pollution MCP runner**: `scripts/run-mcp.sh` isolates dependencies in `~/.cache/antigravity-telegram/venv` and routes all bootstrap output to `stderr`.

---

## Architecture

```text
Antigravity / MCP Client
  └─ stdio JSON-RPC ─▶ scripts/run-mcp.sh ─▶ python -m telegram_mcp.server (20 MCP tools)
                                                   │
                                                   ▼
                                            TelegramService
                                         ┌─────────┴──────────┐
                                         ▼                    ▼
                                   PolicyEngine          IndexDB (SQLite + FTS5)
                                         │               ~/.config/antigravity-telegram/index.sqlite
                                         ▼
                                  TelethonBackend (MTProto)
                                  ~/.config/antigravity-telegram/telegram.session (0600)
```

All credentials, session keys, policy settings, downloaded media, and the local FTS5 index are stored privately in `~/.config/antigravity-telegram/` (`0700` directory, `0600` files) — never inside the plugin folder or git repository. Override the directory via `TELEGRAM_MCP_DATA_DIR`.

---

## Quickstart (2-Minute Setup)

### 1. Clone and install the plugin

```sh
git clone https://github.com/danielvigil1/antigravity-telegram-plugin.git
cd antigravity-telegram-plugin
./install.sh --symlink-ctl
```

This copies only runtime files into `~/.gemini/config/plugins/telegram`, warms the isolated Python environment (`~/.cache/antigravity-telegram/venv`), and symlinks `telegram-ctl` into `~/.local/bin/telegram-ctl`.

> Ensure `~/.local/bin` is on your `PATH`, or invoke `~/.gemini/config/plugins/telegram/scripts/telegram-ctl` directly.

### 2. Get Telegram API credentials

1. Open [https://my.telegram.org](https://my.telegram.org) and sign in with your phone number.
2. Go to **API development tools** and create an application.
3. Keep your numeric `api_id` and `api_hash` handy.

### 3. Sign in via QR code (recommended)

```sh
telegram-ctl login --qr
```

Scan the terminal QR code in Telegram on your phone (**Settings -> Devices -> Link Desktop Device**). Two-step verification (2FA) passwords are prompted with hidden input.

Prefer SMS/in-app code login instead?

```sh
telegram-ctl login --phone
```

### 4. Verify & enable in Antigravity

```sh
telegram-ctl doctor
telegram-ctl status
```

Open Antigravity **Customizations -> Plugins -> Telegram** and enable/reload the plugin.

---

## MCP Tool Reference (20 Tools)

| Tool | Category | Access / Hint | Key Parameters | Purpose |
| --- | --- | --- | --- | --- |
| `telegram_status` | Status | Read-only | — | Check credentials, auth state, active policy summary, and index stats |
| `telegram_list_folders` | Discovery | Read-only | — | List Telegram folders with visible chat counts |
| `telegram_list_chats` | Discovery | Read-only | `folder`, `chat_type`, `unread_only`, `include_archived`, `query`, `limit` | List policy-allowed chats and metadata |
| `telegram_get_chat_info` | Discovery | Read-only | `chat` | Resolve a chat (`ID`, `@user`, title, or link) and return metadata + policy access |
| `telegram_list_forum_topics` | Discovery | Read-only | `chat`, `query`, `limit` | List topics in a Telegram forum supergroup |
| `telegram_get_unread_summary` | Reading | Read-only | `folder`, `max_chats`, `messages_per_chat`, `include_bots` | Triage unread chats with latest messages and permalinks |
| `telegram_get_messages` | Reading | Read-only | `chat`, `limit`, `topic_id`, `before_id`, `after_id`, `since`, `until`, `from_user`, `include_reply_previews`, `max_chars` | Read recent or filtered messages without marking read |
| `telegram_get_message_context` | Reading | Read-only | `chat`, `message_id`, `before`, `after`, `max_chars` | Fetch surrounding messages before/after an anchor message |
| `telegram_get_message_thread` | Reading | Read-only | `chat`, `message_id`, `limit`, `max_chars` | Reconstruct channel comments, forum topic replies, or reply chains |
| `telegram_get_message_by_link` | Reading | Read-only | `url`, `context_before`, `context_after`, `max_chars` | Resolve a `t.me/...` or `t.me/c/...` link with surrounding context |
| `telegram_get_pinned_messages` | Reading | Read-only | `chat`, `limit`, `max_chars` | List pinned messages in a policy-allowed chat |
| `telegram_list_participants` | Discovery | Read-only | `chat`, `query`, `limit` | List chat/group members and roles (`creator`, `admin`, `member`) |
| `telegram_search_messages` | Search | Read-only | `query`, `chat`, `folder`, `topic_id`, `from_user`, `since`, `until`, `limit`, `max_chars` | Live MTProto search (chat/topic, folder sweep, or policy-filtered global) |
| `telegram_sync_index` | Archive | Local write | `chat`, `folder`, `days`, `limit_per_chat`, `max_chats` | Incrementally sync allowed chats into local SQLite FTS5 index |
| `telegram_search_index` | Archive | Read-only | `query`, `chat`, `folder`, `from_user`, `since`, `until`, `has_media`, `has_links`, `limit` | Fast offline FTS5 & metadata search (policy-filtered) |
| `telegram_index_stats` | Archive | Read-only | — | Inspect local FTS5 archive counts and sync checkpoints |
| `telegram_download_media` | Media | Local write | `chat`, `message_id`, `output_path` | Download attachment safely with size limits and path traversal guards |
| `telegram_list_drafts` | Drafts | Read-only | — | List active server-side Telegram drafts across allowed chats |
| `telegram_save_draft` | Drafts | Draft write | `chat`, `text`, `reply_to_msg_id`, `topic_id`, `link_preview`, `clear` | Stage or clear a cloud draft WITHOUT sending (requires `read_and_draft` or higher) |
| `telegram_send_message` | Send | Send write | `chat`, `text`, `reply_to_msg_id`, `topic_id`, `link_preview` | Send immediately (requires `read_draft_and_send`; restricted by `send_allowlist` if configured) |

---

## CLI (`telegram-ctl`) Reference

| Command | Purpose |
| --- | --- |
| `telegram-ctl login [--qr \| --phone] [--api-id INT]` | Store API credentials (`0600`) and authenticate MTProto session |
| `telegram-ctl status [--json]` | Show credential/session state, active policy, FTS5 stats, and plugin install |
| `telegram-ctl doctor [--json]` | Verify Python >=3.11, deps, SQLite FTS5, `0700`/`0600` permissions, and DB health |
| `telegram-ctl config [--show \| ...]` | Inspect or atomically update `policy.json` (`0600`) |
| `telegram-ctl folders [--json]` | List Telegram folders and visible dialogs with `chat_id` and `@username` |
| `telegram-ctl sync [--folder NAME] [--chat CHAT] [--days N] [--limit N] [--max-chats N] [--json]` | Sync messages incrementally into local `index.sqlite` |
| `telegram-ctl search <query> [--folder NAME] [--chat CHAT] [--since ISO] [--until ISO] [--limit N] [--json]` | Run offline policy-filtered FTS5 search from the terminal |
| `telegram-ctl logout [--purge] [--yes]` | Revoke session via `log_out()` and delete `.session*` (`--purge` also deletes credentials & index) |

---

## Safety Modes & Chat Scoping Recipes

### Safety Modes (`policy.json`)

| Mode | Reading & Search | Cloud Drafts (`telegram_save_draft`) | Sending (`telegram_send_message`) |
| --- | --- | --- | --- |
| `read_only` | Allowed (scoped) | Blocked | Blocked |
| `read_and_draft` *(default)* | Allowed (scoped) | Allowed (scoped) | Blocked |
| `read_draft_and_send` | Allowed (scoped) | Allowed (scoped) | Allowed (and optionally restricted by `send_allowlist`) |

### Common Configuration Recipes

Find chat IDs and folder names first:

```sh
telegram-ctl folders
```

**1. Maximum lockdown (read-only on specific folders, no DMs):**

```sh
telegram-ctl config \
  --mode read_only \
  --allow-folder "Research" \
  --allow-folder "Alerts" \
  --include-dms false \
  --include-bots false
```

**2. Default daily driver (read + cloud drafts, excluding noisy chats):**

```sh
telegram-ctl config \
  --mode read_and_draft \
  --deny-chat "@noisy_channel" \
  --deny-chat -1001234567890
```

**3. Scoped sending (only Saved Messages `"me"` and one approved chat):**

```sh
telegram-ctl config \
  --mode read_draft_and_send \
  --clear-send-allowlist \
  --send-allow me \
  --send-allow -1009876543210
```

**4. Replace `allow_chats` cleanly:**

```sh
telegram-ctl config --clear-allow-chats --allow-chat -1001111111111 --allow-chat @desk_feed
```

---

## Local FTS5 Search Tips

Telegram's server-side search ignores symbols and cannot search cleanly across an entire folder in one sweep. The local SQLite FTS5 index solves both:

```sh
# Sync the last 14 days from a folder
telegram-ctl sync --folder "Macro" --days 14 --limit 300

# Instant offline FTS5 search
telegram-ctl search '$BTC' --folder "Macro"
telegram-ctl search '"HYPE/USDC"' --since 2026-01-01
telegram-ctl search '"0x1234abcd"' --limit 20
```

- **Cashtags & pairs**: Tokenizer preserves `$`, `@`, `#`, `_`, `-`, `/` inside tokens so `$BTC`, `@handle`, `#macro`, and `ETH/BTC` stay searchable.
- **Policy enforced offline**: `search` and `telegram_search_index` evaluate `policy.json` (`deny_chats`, `allow_chats`, `allow_folders`, chat-type flags) before returning any hit.

---

## Use with Claude Code, Codex, or Cursor

Point any stdio-capable MCP client at `scripts/run-mcp.sh` inside your installed plugin directory:

```json
{
  "mcpServers": {
    "telegram": {
      "command": "/bin/sh",
      "args": ["~/.gemini/config/plugins/telegram/scripts/run-mcp.sh"]
    }
  }
}
```

> Expand `~` to your absolute home path if your MCP client does not expand `~` in `args`.

---

## Troubleshooting

- **`not_authenticated` error**: Run `telegram-ctl login --qr` in your terminal. If the session was terminated from Telegram **Settings -> Devices**, run `telegram-ctl logout` then `telegram-ctl login --qr`.
- **`policy_violation` error**: Run `telegram-ctl config --show` to inspect `mode`, `allow_chats`, `deny_chats`, `allow_folders`, `include_*`, or `send_allowlist`.
- **`rate_limited` (`FloodWait`)**: Telegram throttled requests for `retry_after_seconds`. Wait the requested cooldown or keep sync batches narrower (`--days`, `--max-chats`, `--limit`).
- **Permission failure in `telegram-ctl doctor`**: Run `chmod 700 ~/.config/antigravity-telegram` and `chmod 600 ~/.config/antigravity-telegram/*`.
- **SQLite session lock when Antigravity is open**: Avoid running network CLI commands (`telegram-ctl sync`, `telegram-ctl status`, `telegram-ctl folders`) concurrently while the `telegram` MCP server holds `telegram.session` open; use the MCP tools (`telegram_sync_index`, `telegram_status`) inside Antigravity instead. Offline CLI commands (`telegram-ctl search`, `telegram-ctl doctor`, `telegram-ctl config`) are always safe to run concurrently.
- **Clean reset / uninstall**: Run `telegram-ctl logout --purge` and remove `~/.gemini/config/plugins/telegram` and `~/.cache/antigravity-telegram`.

See [SECURITY.md](SECURITY.md) for the complete MTProto threat model, permission guarantees, and revocation instructions.
