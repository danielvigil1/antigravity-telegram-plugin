"""Path and secure file-system helpers for antigravity-telegram-mcp."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

ENV_DATA_DIR = "TELEGRAM_MCP_DATA_DIR"
DEFAULT_DATA_DIR_NAME = "antigravity-telegram"


def get_data_dir() -> Path:
    """Return the runtime data directory, outside any git repository or plugin root."""
    override = os.environ.get(ENV_DATA_DIR, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".config" / DEFAULT_DATA_DIR_NAME).resolve()


def get_downloads_dir(data_dir: Path | None = None) -> Path:
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "downloads"


def get_credentials_path(data_dir: Path | None = None) -> Path:
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "credentials.json"


def get_policy_path(data_dir: Path | None = None) -> Path:
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "policy.json"


def get_session_path(data_dir: Path | None = None) -> Path:
    """Return the base session path (without .session suffix) passed to Telethon."""
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "telegram"


def get_session_file_path(data_dir: Path | None = None) -> Path:
    """Return the concrete SQLite session file path created by Telethon."""
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "telegram.session"


def get_index_db_path(data_dir: Path | None = None) -> Path:
    base = data_dir.resolve() if data_dir is not None else get_data_dir()
    return base / "index.sqlite"


def ensure_secure_dir(path: Path) -> Path:
    """Create directory if needed and restrict permissions to owner only (0700)."""
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def enforce_secure_file(path: Path) -> None:
    """Set file mode to 0600 if it exists."""
    if path.exists():
        os.chmod(path, 0o600)


def write_secure_json(path: Path, data: Any) -> Path:
    """Atomically write JSON with 0600 permissions inside an 0700 parent directory."""
    ensure_secure_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return path
