"""Configuration, safety modes, and structured errors for antigravity-telegram-mcp."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from .paths import get_credentials_path, get_policy_path, write_secure_json


class TelegramMCPError(Exception):
    """Base error with machine-readable error_type and remediation guidance."""

    error_type: str = "telegram_mcp_error"

    def __init__(
        self,
        message: str,
        *,
        error_type: str | None = None,
        remediation: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if error_type is not None:
            self.error_type = error_type
        self.remediation = remediation
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error_type": self.error_type,
            "message": str(self),
        }
        if self.remediation:
            payload["remediation"] = self.remediation
        if self.details:
            payload["details"] = self.details
        return payload


class ConfigurationError(TelegramMCPError):
    error_type = "configuration_error"


class NotAuthenticatedError(TelegramMCPError):
    error_type = "not_authenticated"


class PolicyViolationError(TelegramMCPError):
    error_type = "policy_violation"


class RateLimitError(TelegramMCPError):
    error_type = "rate_limited"

    def __init__(self, message: str, *, retry_after: int, remediation: str | None = None) -> None:
        super().__init__(
            message,
            remediation=remediation or f"Telegram FloodWait active. Retry after {retry_after} seconds.",
            details={"retry_after_seconds": retry_after},
        )
        self.retry_after = retry_after


class EntityResolutionError(TelegramMCPError):
    error_type = "entity_resolution_error"

    def __init__(
        self,
        message: str,
        *,
        candidates: list[dict[str, Any]] | None = None,
        remediation: str | None = None,
    ) -> None:
        details = {"candidates": candidates} if candidates else {}
        super().__init__(message, remediation=remediation, details=details)
        self.candidates = candidates or []


class SafetyMode(StrEnum):
    READ_ONLY = "read_only"
    READ_AND_DRAFT = "read_and_draft"
    READ_DRAFT_AND_SEND = "read_draft_and_send"


@dataclass(frozen=True)
class CredentialsConfig:
    api_id: int
    api_hash: str
    phone: str | None = None

    def __repr__(self) -> str:
        return (
            f"CredentialsConfig(api_id={self.api_id}, "
            f"api_hash='***', phone={'***' if self.phone else None})"
        )


def _validate_api_id(raw: Any) -> int:
    if isinstance(raw, bool):
        raise ConfigurationError(
            "Invalid Telegram api_id (expected positive integer).",
            remediation="Provide a valid integer api_id from https://my.telegram.org.",
        )
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(
            "Invalid Telegram api_id (must be a positive integer).",
            remediation="Provide a valid integer api_id from https://my.telegram.org.",
        ) from exc
    if value <= 0:
        raise ConfigurationError(
            "Invalid Telegram api_id (must be greater than zero).",
            remediation="Provide a valid integer api_id from https://my.telegram.org.",
        )
    return value


def _validate_api_hash(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(
            "Invalid or empty Telegram api_hash.",
            remediation="Obtain a valid api_hash from https://my.telegram.org and re-run telegram-ctl login.",
        )
    cleaned = raw.strip()
    if len(cleaned) < 8:
        raise ConfigurationError(
            "Telegram api_hash appears malformed.",
            remediation="Verify your api_hash from https://my.telegram.org and re-run telegram-ctl login.",
        )
    return cleaned


def load_credentials(credentials_path: Path | None = None) -> CredentialsConfig:
    """Load credentials from environment variables or credentials.json, failing cleanly."""
    env_id = os.environ.get("TELEGRAM_API_ID", "").strip()
    env_hash = os.environ.get("TELEGRAM_API_HASH", "").strip()
    env_phone = os.environ.get("TELEGRAM_PHONE", "").strip() or None

    if env_id or env_hash:
        if not (env_id and env_hash):
            raise ConfigurationError(
                "Both TELEGRAM_API_ID and TELEGRAM_API_HASH must be set when using environment credentials.",
                remediation="Set both TELEGRAM_API_ID and TELEGRAM_API_HASH or run telegram-ctl login.",
            )
        return CredentialsConfig(
            api_id=_validate_api_id(env_id),
            api_hash=_validate_api_hash(env_hash),
            phone=env_phone,
        )

    path = credentials_path or get_credentials_path()
    if not path.exists():
        raise NotAuthenticatedError(
            f"Telegram credentials not configured at {path}.",
            remediation="Run `telegram-ctl login` in your terminal to set API credentials and sign in.",
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(
            f"Credentials file at {path} is unreadable or corrupted JSON.",
            remediation="Fix or re-create credentials via `telegram-ctl login`.",
        ) from exc

    if not isinstance(data, dict):
        raise ConfigurationError(
            f"Credentials file at {path} must contain a JSON object.",
            remediation="Re-run `telegram-ctl login` to regenerate credentials.json.",
        )

    phone = data.get("phone")
    if phone is not None and not isinstance(phone, str):
        raise ConfigurationError("Field 'phone' in credentials.json must be a string or null.")

    return CredentialsConfig(
        api_id=_validate_api_id(data.get("api_id")),
        api_hash=_validate_api_hash(data.get("api_hash")),
        phone=phone.strip() if isinstance(phone, str) and phone.strip() else None,
    )


def save_credentials(creds: CredentialsConfig, credentials_path: Path | None = None) -> Path:
    path = credentials_path or get_credentials_path()
    payload: dict[str, Any] = {
        "api_id": _validate_api_id(creds.api_id),
        "api_hash": _validate_api_hash(creds.api_hash),
    }
    if creds.phone:
        payload["phone"] = creds.phone.strip()
    return write_secure_json(path, payload)


def _normalize_str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigurationError(
            f"Policy field '{field_name}' must be a list of chat IDs, usernames, or names."
        )
    out: list[str] = []
    for item in value:
        if isinstance(item, bool):
            raise ConfigurationError(f"Policy field '{field_name}' cannot contain booleans.")
        if isinstance(item, (str, int)):
            cleaned = str(item).strip()
            if cleaned:
                out.append(cleaned)
        else:
            raise ConfigurationError(f"Policy field '{field_name}' must contain strings or integers.")
    return out


def _validate_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigurationError(f"Policy field '{field_name}' must be a boolean.")
    return value


def _validate_int(value: Any, field_name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigurationError(f"Policy field '{field_name}' must be an integer.")
    if value < minimum or value > maximum:
        raise ConfigurationError(
            f"Policy field '{field_name}' must be between {minimum} and {maximum}."
        )
    return value


@dataclass
class PolicyConfig:
    mode: SafetyMode = SafetyMode.READ_AND_DRAFT
    allow_chats: list[str] = field(default_factory=list)
    deny_chats: list[str] = field(default_factory=list)
    allow_folders: list[str] = field(default_factory=list)
    include_dms: bool = True
    include_bots: bool = True
    include_groups: bool = True
    include_channels: bool = True
    include_archived: bool = False
    send_allowlist: list[str] = field(default_factory=list)
    max_media_download_mb: int = 25
    flood_wait_auto_sleep_sec: int = 15
    default_max_chars: int = 2000

    _ALLOWED_KEYS = frozenset(
        {
            "mode",
            "allow_chats",
            "deny_chats",
            "allow_folders",
            "include_dms",
            "include_bots",
            "include_groups",
            "include_channels",
            "include_archived",
            "send_allowlist",
            "max_media_download_mb",
            "flood_wait_auto_sleep_sec",
            "default_max_chars",
        }
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "allow_chats": list(self.allow_chats),
            "deny_chats": list(self.deny_chats),
            "allow_folders": list(self.allow_folders),
            "include_dms": self.include_dms,
            "include_bots": self.include_bots,
            "include_groups": self.include_groups,
            "include_channels": self.include_channels,
            "include_archived": self.include_archived,
            "send_allowlist": list(self.send_allowlist),
            "max_media_download_mb": self.max_media_download_mb,
            "flood_wait_auto_sleep_sec": self.flood_wait_auto_sleep_sec,
            "default_max_chars": self.default_max_chars,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyConfig:
        if not isinstance(raw, dict):
            raise ConfigurationError("policy.json must contain a JSON object.")

        unknown = set(raw.keys()) - cls._ALLOWED_KEYS
        if unknown:
            raise ConfigurationError(
                f"Unknown field(s) in policy.json: {', '.join(sorted(unknown))}.",
                remediation="Remove unknown keys or run `telegram-ctl config --show` to inspect valid fields.",
            )

        defaults = cls()
        raw_mode = raw.get("mode", defaults.mode.value)
        try:
            mode = SafetyMode(raw_mode)
        except ValueError as exc:
            valid = ", ".join(m.value for m in SafetyMode)
            raise ConfigurationError(
                f"Invalid safety mode {raw_mode!r}; expected one of: {valid}."
            ) from exc

        return cls(
            mode=mode,
            allow_chats=_normalize_str_list(raw.get("allow_chats", []), "allow_chats"),
            deny_chats=_normalize_str_list(raw.get("deny_chats", []), "deny_chats"),
            allow_folders=_normalize_str_list(raw.get("allow_folders", []), "allow_folders"),
            include_dms=_validate_bool(raw.get("include_dms", defaults.include_dms), "include_dms"),
            include_bots=_validate_bool(raw.get("include_bots", defaults.include_bots), "include_bots"),
            include_groups=_validate_bool(
                raw.get("include_groups", defaults.include_groups), "include_groups"
            ),
            include_channels=_validate_bool(
                raw.get("include_channels", defaults.include_channels), "include_channels"
            ),
            include_archived=_validate_bool(
                raw.get("include_archived", defaults.include_archived), "include_archived"
            ),
            send_allowlist=_normalize_str_list(raw.get("send_allowlist", []), "send_allowlist"),
            max_media_download_mb=_validate_int(
                raw.get("max_media_download_mb", defaults.max_media_download_mb),
                "max_media_download_mb",
                minimum=1,
                maximum=2048,
            ),
            flood_wait_auto_sleep_sec=_validate_int(
                raw.get("flood_wait_auto_sleep_sec", defaults.flood_wait_auto_sleep_sec),
                "flood_wait_auto_sleep_sec",
                minimum=0,
                maximum=120,
            ),
            default_max_chars=_validate_int(
                raw.get("default_max_chars", defaults.default_max_chars),
                "default_max_chars",
                minimum=100,
                maximum=50000,
            ),
        )


def load_policy(policy_path: Path | None = None) -> PolicyConfig:
    """Load policy.json, failing closed if present and corrupted."""
    path = policy_path or get_policy_path()
    if not path.exists():
        return PolicyConfig()
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(
            f"Policy file at {path} is corrupted or unreadable (failing closed).",
            remediation=f"Repair {path}, or run `telegram-ctl config --reset` to restore valid policy.",
        ) from exc
    return PolicyConfig.from_dict(data)


def save_policy(policy: PolicyConfig, policy_path: Path | None = None) -> Path:
    path = policy_path or get_policy_path()
    # Re-validate round-trip before writing
    validated = PolicyConfig.from_dict(policy.to_dict())
    return write_secure_json(path, validated.to_dict())
