# Security Model & Threat Boundaries

This plugin connects directly to Telegram's MTProto API from your local machine using a user session (`Telethon`). Because security on a personal messaging account requires clarity about where guarantees come from, this document explains both **what Telegram enforces** and **what this plugin enforces locally**.

---

## 1. Honest MTProto Trust Model

Telegram does **not** offer scoped, server-side read-only OAuth tokens for user accounts. Any authenticated MTProto session (whether official Telegram Desktop or a local Telethon client) holds user-level session keys on Telegram's servers.

Therefore, **safety boundaries are enforced locally by the MCP server before any write RPC is issued**:

1. **Default mode is `read_and_draft` (never auto-send):**
   - Out-of-the-box, `telegram_send_message` fails closed with `policy_violation`.
   - Only `telegram_save_draft` is enabled by default, staging (or clearing with `clear=True`) messages in your Telegram draft bar for a chat or forum `topic_id` under `PolicyEngine` rules, without sending.
2. **Strict `read_only` mode:**
   - Setting `mode = "read_only"` (`telegram-ctl config --mode read_only`) blocks **both** sending and saving drafts. No state-changing chat/message calls can execute.
3. **Scoped `read_draft_and_send` + `send_allowlist`:**
   - Even if you enable `read_draft_and_send`, setting `send_allowlist` restricts `telegram_send_message` strictly to explicitly named chat IDs, usernames, or `"me"` (Saved Messages). All other chats remain blocked from sending.
4. **No runtime self-escalation:**
   - There is **no MCP tool** to modify `policy.json`, change `SafetyMode`, or alter `allow_chats` / `deny_chats` / `send_allowlist`. Policy changes require running `telegram-ctl config` locally in your terminal (or editing `policy.json` directly).

---

## 2. Fail-Closed Access Policy (`policy.json`)

Every live MTProto tool and every local FTS5 index query (`telegram_search_index`) evaluates `PolicyEngine`:

- **`deny_chats` always wins** over `allow_chats` and `allow_folders`.
- **`allow_chats`** (when non-empty) restricts visibility exclusively to matching chat IDs, `@usernames`, or `"me"`.
- **`allow_folders`** (when non-empty) restricts visibility exclusively to chats present in the named Telegram folders.
- **`topic_id` scoping stays inside allowed chats**: `telegram_search_messages` rejects `topic_id` unless an explicit policy-allowed `chat` is specified so topic searches cannot bypass chat or folder boundaries, while `telegram_save_draft` and `telegram_send_message` validate `topic_id` strictly against the resolved target chat.
- **Chat-type toggles** (`include_dms`, `include_bots`, `include_groups`, `include_channels`, `include_archived`) apply consistently across listing, reading, searching, context, threads, drafts (both saving and `clear=True`), and sends; `include_archived=false` blocks archived chats unless you explicitly pass `include_archived=true` to `telegram_list_chats` for metadata inspection.
- **Unknown or malformed `policy.json` fails closed**: corrupted JSON or unknown keys raise `ConfigurationError` and refuse to fall back to permissive defaults.
- **No silent truncation surprises**: long messages truncate cleanly with `text_truncated: true` and `full_text_length` so callers know when text was clipped.

---

## 3. Read-State Preservation

- The MCP server **never** invokes Telegram's `messages.readHistory` or `send_read_acknowledge` RPCs.
- Listing chats, summarizing unread messages, searching history, opening threads, and downloading attachments do **not** clear unread badges or send read receipts.

---

## 4. Credential, Session, and File-System Hygiene

All sensitive runtime artifacts live outside the plugin directory and outside any git repository, defaulting to:

```text
~/.config/antigravity-telegram/   (override via TELEGRAM_MCP_DATA_DIR)
```

- **Directory permissions (`0700`)**: Created and enforced owner-only (`drwx------`).
- **Sensitive file permissions (`0600`)**: Enforced on:
  - `credentials.json` (`api_id`, `api_hash`, optional `phone`)
  - `telegram.session` (MTProto session key database)
  - `policy.json`
- **Secret redaction**:
  - `CredentialsConfig.__repr__` masks `api_hash` and `phone`.
  - CLI commands (`login`, `status`, `doctor`) and `telegram_status` never return or print `api_hash`, phone numbers, 2FA passwords, or session strings.
  - `api_hash` and 2FA password prompts use `getpass.getpass()` (hidden terminal input).

Run `telegram-ctl doctor` at any time to verify permissions and file integrity.

---

## 5. Media Download Path & Size Guards

`telegram_download_media` enforces two local guards before writing bytes to disk:

1. **Size limit (`max_media_download_mb`, default `25` MB)**: Rejects oversized attachments with `policy_violation` before downloading.
2. **Path traversal & protected-root guard (`PolicyEngine.validate_download_path`)**:
   - Strips directory components from remote filenames (`sanitize_filename`) so malicious attachment filenames cannot escape the target directory.
   - Blocks null bytes and `..` path traversal components.
   - Rejects overwriting sensitive targets (`credentials.json`, `policy.json`, `index.sqlite*`, `*.session*`).
   - Refuses writes into `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.gemini`, `~/.config`, `~/.cache/antigravity-telegram`, `~/Library`, dotfiles (`~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.zprofile`, `~/.profile`, `~/.gitconfig`, `~/.netrc`), system directories (`/etc`, `/private/etc`, `/usr`, `/bin`, `/sbin`, `/System`, `/Library`), or any location inside `~/.config/antigravity-telegram/` outside `downloads/`.

---

## 6. Rate-Limit & FloodWait Safety

- Telethon's automatic large sleep is disabled or bounded (`flood_wait_auto_sleep_sec`, default `15` seconds).
- If Telegram returns a `FloodWaitError` longer than `flood_wait_auto_sleep_sec`, the server fails fast with a structured `rate_limited` error (`retry_after_seconds`) rather than hanging an MCP request or hammering Telegram's servers.
- Sync commands support bounded `days`, `limit_per_chat`, and `max_chats` parameters so indexing stays lightweight.

---

## 7. Session Revocation & Full Local Purge

You can revoke access at any time from either end:

- **From your phone/desktop Telegram app (instant remote kill switch):**
  Go to **Settings -> Devices**, select the active session, and tap **Terminate Session**.
- **From your local terminal:**
  - `telegram-ctl logout`: logs out the MTProto session on Telegram servers and deletes local `telegram.session*` files.
  - `telegram-ctl logout --purge`: logs out and deletes `telegram.session*`, `credentials.json`, and `index.sqlite*`.
