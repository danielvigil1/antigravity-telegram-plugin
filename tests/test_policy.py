"""Tests for PolicyEngine, SafetyMode enforcement, and download path guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from telegram_mcp.config import (
    ConfigurationError,
    PolicyConfig,
    PolicyViolationError,
    SafetyMode,
    load_policy,
)
from telegram_mcp.policy import PolicyEngine


def test_deny_overrides_allow_and_folders() -> None:
    policy = PolicyConfig(
        allow_chats=["-10012345", "@trading_chat"],
        deny_chats=["12345"],
        allow_folders=["Trading"],
    )
    engine = PolicyEngine(policy)

    allowed, reason = engine.is_chat_allowed(
        chat_id=-10012345,
        username="trading_chat",
        chat_type="supergroup",
        folder_names=["Trading"],
    )
    assert not allowed
    assert "deny_chats" in reason


def test_supergroup_id_normalization_does_not_collide_with_dm() -> None:
    policy = PolicyConfig(deny_chats=["-100555666"])
    engine = PolicyEngine(policy)

    blocked_sg, _ = engine.is_chat_allowed(chat_id=-100555666, chat_type="supergroup")
    allowed_dm, _ = engine.is_chat_allowed(chat_id=555666, chat_type="dm")
    assert not blocked_sg
    assert allowed_dm


def test_chat_type_and_archive_toggles() -> None:
    policy = PolicyConfig(
        include_dms=False,
        include_bots=False,
        include_groups=True,
        include_channels=True,
        include_archived=False,
    )
    engine = PolicyEngine(policy)

    assert not engine.is_chat_allowed(chat_id=10, chat_type="dm")[0]
    assert not engine.is_chat_allowed(chat_id=11, chat_type="bot")[0]
    assert engine.is_chat_allowed(chat_id=-100999, chat_type="supergroup")[0]
    assert not engine.is_chat_allowed(chat_id=-100999, chat_type="supergroup", archived=True)[0]
    assert engine.is_chat_allowed(
        chat_id=-100999, chat_type="supergroup", archived=True, include_archived_override=True
    )[0]
    # Unknown chat type fails closed
    assert not engine.is_chat_allowed(chat_id=99, chat_type="mystery_type")[0]


def test_safety_modes_for_draft_and_send() -> None:
    read_only = PolicyEngine(PolicyConfig(mode=SafetyMode.READ_ONLY))
    with pytest.raises(PolicyViolationError):
        read_only.require_draft_allowed(chat_id=1, chat_type="dm")
    with pytest.raises(PolicyViolationError):
        read_only.require_send_allowed(chat_id=1, chat_type="dm")

    read_draft = PolicyEngine(PolicyConfig(mode=SafetyMode.READ_AND_DRAFT))
    read_draft.require_draft_allowed(chat_id=1, chat_type="dm")
    with pytest.raises(PolicyViolationError):
        read_draft.require_send_allowed(chat_id=1, chat_type="dm")

    scoped_send = PolicyEngine(
        PolicyConfig(mode=SafetyMode.READ_DRAFT_AND_SEND, send_allowlist=["me", "@desk_bot"])
    )
    scoped_send.require_send_allowed(chat_id=42, chat_type="dm", is_self=True)
    scoped_send.require_send_allowed(chat_id=99, username="desk_bot", chat_type="bot")
    with pytest.raises(PolicyViolationError):
        scoped_send.require_send_allowed(chat_id=777, username="random_user", chat_type="dm")


def test_download_path_validation_blocks_traversal_and_sensitive_targets(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    downloads_dir = data_dir / "downloads"
    downloads_dir.mkdir(parents=True)

    engine = PolicyEngine(PolicyConfig(max_media_download_mb=10))

    default_target = engine.validate_download_path(None, "../../evil/chart.png", downloads_dir)
    assert default_target.parent == downloads_dir.resolve()
    assert default_target.name == "__evil_chart.png" or default_target.name == "chart.png"

    for bad in [
        "../../.ssh/id_rsa",
        "../credentials.json",
        str(data_dir / "credentials.json"),
        str(data_dir / "telegram.session"),
        str(downloads_dir / "telegram.session"),
        str(Path.home() / ".ssh" / "authorized_keys"),
        str(Path.home() / ".zshrc"),
        str(Path.home() / "Library" / "Preferences" / "com.apple.test.plist"),
        "/etc/passwd",
        "bad\x00name.png",
    ]:
        with pytest.raises(PolicyViolationError):
            engine.validate_download_path(bad, "file.png", downloads_dir)

    subdir_target = engine.validate_download_path("charts/", "file.png", downloads_dir)
    assert subdir_target == (downloads_dir / "charts" / "file.png").resolve()

    allowed_work = tmp_path / "workspace" / "chart.png"
    allowed_work.parent.mkdir()
    assert engine.validate_download_path(str(allowed_work), "chart.png", downloads_dir) == allowed_work.resolve()


def test_corrupted_policy_file_fails_closed(tmp_path: Path) -> None:
    bad_policy = tmp_path / "policy.json"
    bad_policy.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_policy(bad_policy)

    unknown_key_policy = tmp_path / "policy_unknown.json"
    unknown_key_policy.write_text('{"mode": "read_only", "extra_hack": true}', encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_policy(unknown_key_policy)
