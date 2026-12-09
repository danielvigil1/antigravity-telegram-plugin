"""Fail-closed access policy, safety mode enforcement, and download path guards."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterable
from pathlib import Path

from .config import PolicyConfig, PolicyViolationError, SafetyMode

CHANNEL_ID_OFFSET = 1_000_000_000_000

CHANNEL_CHAT_TYPES = frozenset({"channel", "supergroup", "forum", "broadcast"})
GROUP_CHAT_TYPES = frozenset({"group", "basic_group", "supergroup", "forum"})
DM_CHAT_TYPES = frozenset({"dm", "user", "private"})

_SENSITIVE_FILENAMES = frozenset(
    {
        "credentials.json",
        "policy.json",
        "index.sqlite",
        "index.sqlite-wal",
        "index.sqlite-shm",
    }
)
_SENSITIVE_SUFFIXES = (".session", ".session-journal", ".session-wal", ".session-shm")


def normalize_chat_identifier(value: str | int) -> str:
    """Normalize a chat identifier or username for matching."""
    text = str(value).strip()
    if not text:
        return ""
    if text.startswith("@"):
        return text[1:].casefold()
    # Support bare numeric or negative IDs
    if re.fullmatch(r"-?\d+", text):
        return text
    return text.casefold()


def _entry_matches_chat(
    entry: str,
    chat_id: int,
    username: str | None,
    chat_type: str,
    *,
    is_self: bool = False,
) -> bool:
    norm = normalize_chat_identifier(entry)
    if not norm:
        return False

    if norm == "me" and is_self:
        return True

    if username and norm == username.lstrip("@").casefold():
        return True

    chat_id_str = str(chat_id)
    if norm == chat_id_str:
        return True

    # Normalize canonical Telethon marked channel IDs (-(10^12 + internal_id)),
    # plus synthetic -100<id> prefixes used in lightweight tests, without colliding with DMs.
    if chat_id <= -CHANNEL_ID_OFFSET:
        internal_str = str(abs(chat_id) - CHANNEL_ID_OFFSET)
        if norm == internal_str or norm == str(chat_id):
            return True
    elif chat_type in CHANNEL_CHAT_TYPES or chat_id_str.startswith("-100"):
        stripped = chat_id_str[4:] if chat_id_str.startswith("-100") else chat_id_str.lstrip("-")
        if norm == stripped or norm == f"-100{stripped}":
            return True
        if stripped.isdigit():
            canonical = f"-{CHANNEL_ID_OFFSET + int(stripped)}"
            if norm == canonical:
                return True

    return False


def _matches_any(
    entries: Iterable[str],
    chat_id: int,
    username: str | None,
    chat_type: str,
    *,
    is_self: bool = False,
) -> bool:
    return any(
        _entry_matches_chat(entry, chat_id, username, chat_type, is_self=is_self)
        for entry in entries
    )


def sanitize_filename(name: str | None, fallback: str = "attachment.bin") -> str:
    """Sanitize a remote filename so it cannot escape the target directory."""
    if not name:
        return fallback
    cleaned = name.replace("\x00", "").replace("\\", "/")
    base = os.path.basename(cleaned).strip()
    base = base.replace("..", "_")
    base = re.sub(r"[\r\n\t]+", "_", base)
    if not base or base in {".", ".."}:
        return fallback
    return base[:180]


def _norm_path(path: Path) -> Path:
    if sys.platform in {"darwin", "win32"}:
        return Path(str(path).casefold())
    return path


def _is_relative_to(path: Path, parent: Path) -> bool:
    norm_path = _norm_path(path)
    norm_parent = _norm_path(parent)
    try:
        norm_path.relative_to(norm_parent)
        return True
    except ValueError:
        return False


def _sensitive_roots(data_dir: Path) -> list[Path]:
    home = Path.home().resolve()
    roots = [
        home / ".ssh",
        home / ".gnupg",
        home / ".aws",
        home / ".kube",
        home / ".gemini",
        home / ".config",
        home / ".cache" / "antigravity-telegram",
        home / "Library",
        home / ".zshrc",
        home / ".bashrc",
        home / ".bash_profile",
        home / ".zprofile",
        home / ".profile",
        home / ".gitconfig",
        home / ".netrc",
        Path("/etc"),
        Path("/private/etc"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/System"),
        Path("/Library"),
    ]
    return [r.resolve(strict=False) for r in roots] + [data_dir.resolve(strict=False)]


class PolicyEngine:
    """Evaluates chat visibility, draft/send permissions, and safe media downloads."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy

    def is_chat_allowed(
        self,
        *,
        chat_id: int,
        username: str | None = None,
        chat_type: str = "dm",
        archived: bool = False,
        folder_names: Iterable[str] | None = None,
        include_archived_override: bool = False,
        is_self: bool = False,
    ) -> tuple[bool, str]:
        ctype = (chat_type or "").strip().casefold()

        if _matches_any(self.policy.deny_chats, chat_id, username, ctype, is_self=is_self):
            return False, "Chat is blocked by deny_chats policy."

        if self.policy.allow_chats and not _matches_any(
            self.policy.allow_chats, chat_id, username, ctype, is_self=is_self
        ):
            return False, "Chat is not in allow_chats policy."

        if self.policy.allow_folders:
            allowed_folders_norm = {f.strip().casefold() for f in self.policy.allow_folders if f.strip()}
            chat_folders_norm = {f.strip().casefold() for f in (folder_names or ()) if f and f.strip()}
            if not (allowed_folders_norm & chat_folders_norm):
                return False, "Chat does not belong to any folder in allow_folders policy."

        if ctype in DM_CHAT_TYPES:
            if not self.policy.include_dms:
                return False, "Direct messages are disabled by include_dms=false."
        elif ctype == "bot":
            if not self.policy.include_bots:
                return False, "Bot chats are disabled by include_bots=false."
        elif ctype in GROUP_CHAT_TYPES:
            if not self.policy.include_groups:
                return False, "Group chats are disabled by include_groups=false."
        elif ctype in {"channel", "broadcast"}:
            if not self.policy.include_channels:
                return False, "Channels are disabled by include_channels=false."
        else:
            return False, f"Unsupported or unknown chat_type '{chat_type}' (failing closed)."

        if archived and not (self.policy.include_archived or include_archived_override):
            return False, "Chat is archived and include_archived=false."

        return True, "allowed"

    def require_chat_allowed(
        self,
        *,
        chat_id: int,
        username: str | None = None,
        chat_type: str = "dm",
        archived: bool = False,
        folder_names: Iterable[str] | None = None,
        include_archived_override: bool = False,
        is_self: bool = False,
    ) -> None:
        allowed, reason = self.is_chat_allowed(
            chat_id=chat_id,
            username=username,
            chat_type=chat_type,
            archived=archived,
            folder_names=folder_names,
            include_archived_override=include_archived_override,
            is_self=is_self,
        )
        if not allowed:
            raise PolicyViolationError(
                f"Access to chat {chat_id} denied: {reason}",
                remediation="Update allow/deny rules via `telegram-ctl config` if this chat should be readable.",
                details={"chat_id": chat_id, "reason": reason},
            )

    def require_draft_allowed(
        self,
        *,
        chat_id: int,
        username: str | None = None,
        chat_type: str = "dm",
        archived: bool = False,
        folder_names: Iterable[str] | None = None,
        is_self: bool = False,
    ) -> None:
        if self.policy.mode not in (SafetyMode.READ_AND_DRAFT, SafetyMode.READ_DRAFT_AND_SEND):
            raise PolicyViolationError(
                f"Saving drafts is disabled in safety mode '{self.policy.mode.value}'.",
                remediation="Enable drafts with: `telegram-ctl config --mode read_and_draft`.",
                details={"mode": self.policy.mode.value},
            )
        self.require_chat_allowed(
            chat_id=chat_id,
            username=username,
            chat_type=chat_type,
            archived=archived,
            folder_names=folder_names,
            is_self=is_self,
        )

    def require_send_allowed(
        self,
        *,
        chat_id: int,
        username: str | None = None,
        chat_type: str = "dm",
        archived: bool = False,
        folder_names: Iterable[str] | None = None,
        is_self: bool = False,
    ) -> None:
        if self.policy.mode != SafetyMode.READ_DRAFT_AND_SEND:
            raise PolicyViolationError(
                f"Sending messages is disabled in safety mode '{self.policy.mode.value}'.",
                remediation=(
                    "Use `telegram_save_draft` to stage the message safely without sending, "
                    "or explicitly enable sending with: `telegram-ctl config --mode read_draft_and_send`."
                ),
                details={"mode": self.policy.mode.value, "chat_id": chat_id},
            )
        self.require_chat_allowed(
            chat_id=chat_id,
            username=username,
            chat_type=chat_type,
            archived=archived,
            folder_names=folder_names,
            is_self=is_self,
        )
        if self.policy.send_allowlist and not _matches_any(
            self.policy.send_allowlist, chat_id, username, chat_type, is_self=is_self
        ):
            raise PolicyViolationError(
                f"Chat {chat_id} is not in send_allowlist.",
                remediation=(
                    "Use `telegram_save_draft` instead, or add this chat to send_allowlist via "
                    "`telegram-ctl config --send-allow <chat_id_or_username>`."
                ),
                details={"chat_id": chat_id},
            )

    def validate_media_size(self, size_bytes: int | None) -> None:
        if size_bytes is None:
            return
        max_bytes = self.policy.max_media_download_mb * 1024 * 1024
        if size_bytes > max_bytes:
            size_mb = round(size_bytes / (1024 * 1024), 2)
            raise PolicyViolationError(
                f"Media attachment ({size_mb} MB) exceeds max_media_download_mb ({self.policy.max_media_download_mb} MB).",
                remediation=(
                    f"Increase limit with `telegram-ctl config --max-media-mb {int(size_mb) + 5}` "
                    "if you intentionally want to download larger attachments."
                ),
                details={"size_bytes": size_bytes, "max_bytes": max_bytes},
            )

    def validate_download_path(
        self,
        output_path: str | None,
        default_filename: str,
        downloads_dir: Path,
    ) -> Path:
        safe_default = sanitize_filename(default_filename)
        downloads_resolved = downloads_dir.resolve(strict=False)
        data_dir_resolved = downloads_resolved.parent.resolve(strict=False)

        if not output_path or not output_path.strip():
            target = (downloads_resolved / safe_default).resolve(strict=False)
            if not _is_relative_to(target, downloads_resolved):
                raise PolicyViolationError("Resolved default download path escaped downloads directory.")
            return target

        raw = output_path.strip()
        if "\x00" in raw:
            raise PolicyViolationError("Invalid null byte in output_path.")

        # Block explicit '..' traversal components regardless of relative/absolute form
        raw_parts = raw.replace("\\", "/").split("/")
        if ".." in raw_parts:
            raise PolicyViolationError(
                "Path traversal ('..') is not allowed in download output_path.",
                remediation=f"Omit output_path to save safely under {downloads_resolved}.",
            )

        expanded = Path(raw).expanduser()
        is_relative_input = not expanded.is_absolute()
        candidate = (downloads_resolved / expanded) if is_relative_input else expanded

        if raw.endswith(("/", "\\")) or (candidate.exists() and candidate.is_dir()):
            candidate = candidate / safe_default

        target = candidate.resolve(strict=False)

        if is_relative_input and not _is_relative_to(target, downloads_resolved):
            raise PolicyViolationError(
                f"Relative output_path '{output_path}' escaped the downloads directory.",
                remediation=f"Pass a relative filename inside {downloads_resolved}.",
            )

        target_name = target.name.casefold()
        if target_name in _SENSITIVE_FILENAMES or target_name.endswith(_SENSITIVE_SUFFIXES):
            raise PolicyViolationError(
                f"Refusing to overwrite sensitive file target '{target.name}'.",
                remediation="Choose a regular media filename such as .png, .jpg, or .pdf.",
            )

        # Downloads inside the configured downloads directory are explicitly allowed once filename checks pass.
        if _is_relative_to(target, downloads_resolved):
            return target

        # Protect data_dir outside downloads/, sensitive dotfiles, and OS/home directories.
        for root in _sensitive_roots(data_dir_resolved):
            if _is_relative_to(target, root):
                raise PolicyViolationError(
                    f"Refusing to write download into protected directory '{root}'."
                )

        return target
