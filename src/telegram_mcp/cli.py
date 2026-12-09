"""Command-line interface (`telegram-ctl`) for antigravity-telegram-mcp."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import importlib
import importlib.metadata
import inspect
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    ConfigurationError,
    CredentialsConfig,
    NotAuthenticatedError,
    PolicyConfig,
    PolicyViolationError,
    SafetyMode,
    TelegramMCPError,
    load_credentials,
    load_policy,
    save_credentials,
    save_policy,
)
from .index_db import IndexDB
from .paths import (
    enforce_secure_file,
    ensure_secure_dir,
    get_credentials_path,
    get_data_dir,
    get_downloads_dir,
    get_index_db_path,
    get_policy_path,
    get_session_file_path,
    get_session_path,
)
from .policy import PolicyEngine, normalize_chat_identifier


def _prompt(prompt_text: str, *, default: str | None = None) -> str:
    raw = input(prompt_text)
    cleaned = raw.strip()
    if not cleaned and default is not None:
        return default
    return cleaned


def _prompt_secret(prompt_text: str) -> str:
    return getpass.getpass(prompt_text).strip()


def _confirm(prompt_text: str, *, default: bool = False) -> bool:
    suffix = " [Y/n]: " if default else " [y/N]: "
    answer = input(f"{prompt_text}{suffix}").strip().casefold()
    if not answer:
        return default
    return answer in {"y", "yes"}


def _parse_bool_flag(raw: str) -> bool:
    lowered = raw.strip().casefold()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise ConfigurationError(f"Invalid boolean flag value {raw!r}; expected 'true' or 'false'.")


def _dedupe_extend(existing: list[str], additions: list[str] | None) -> list[str]:
    if not additions:
        return list(existing)
    seen = {item.strip() for item in existing if item.strip()}
    out = [item.strip() for item in existing if item.strip()]
    for raw in additions:
        val = raw.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _get_antigravity_plugin_status() -> dict[str, Any]:
    plugins_base_raw = os.environ.get("ANTIGRAVITY_PLUGINS_DIR", "").strip()
    plugins_base = (
        Path(plugins_base_raw).expanduser().resolve(strict=False)
        if plugins_base_raw
        else (Path.home() / ".gemini" / "config" / "plugins").resolve(strict=False)
    )
    plugin_dir = plugins_base / "telegram"
    manifest = plugin_dir / "plugin.json"
    mcp_cfg = plugin_dir / "mcp_config.json"
    runner = plugin_dir / "scripts" / "run-mcp.sh"
    installed = plugin_dir.is_dir() and manifest.is_file() and mcp_cfg.is_file()
    runner_executable = runner.is_file() and os.access(runner, os.X_OK)
    return {
        "installed": installed,
        "path": str(plugin_dir),
        "manifest_exists": manifest.is_file(),
        "mcp_config_exists": mcp_cfg.is_file(),
        "runner_exists": runner.is_file(),
        "runner_executable": runner_executable,
    }


def _inspect_mode(path: Path, expected_mode: int) -> tuple[str, str]:
    """Return (status, detail) checking POSIX permissions without exposing secrets."""
    actual = stat.S_IMODE(path.stat().st_mode)
    if (actual & 0o077) != 0:
        return (
            "FAIL",
            f"Permissions {oct(actual)} are too permissive (expected {oct(expected_mode)}).",
        )
    if actual != expected_mode:
        return (
            "WARN",
            f"Permissions {oct(actual)} differ from recommended {oct(expected_mode)}.",
        )
    return "PASS", f"Permissions {oct(actual)} OK."


def _read_credentials_file_only(creds_path: Path) -> CredentialsConfig | None:
    """Read credentials.json directly without falling back to env vars."""
    if not creds_path.exists():
        return None
    try:
        data = json.loads(creds_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    api_id = data.get("api_id")
    api_hash = data.get("api_hash")
    phone = data.get("phone")
    if isinstance(api_id, bool):
        return None
    try:
        api_id_int = int(api_id)
    except (TypeError, ValueError):
        return None
    if api_id_int <= 0 or not isinstance(api_hash, str) or len(api_hash.strip()) < 8:
        return None
    clean_phone = phone.strip() if isinstance(phone, str) and phone.strip() else None
    return CredentialsConfig(api_id=api_id_int, api_hash=api_hash.strip(), phone=clean_phone)


def _remove_session_files(session_file: Path) -> list[str]:
    removed: list[str] = []
    for candidate in (
        session_file,
        Path(f"{session_file}-journal"),
        Path(f"{session_file}-wal"),
        Path(f"{session_file}-shm"),
    ):
        if candidate.exists():
            candidate.unlink()
            removed.append(str(candidate))
    return removed


def _build_credentials_for_login(args: argparse.Namespace, creds_path: Path) -> CredentialsConfig:
    print(
        "Telegram API credentials setup:\n"
        "  1. Open https://my.telegram.org and sign in with your phone number.\n"
        "  2. Click 'API development tools' and create an application.\n"
        "  3. Copy your numeric api_id and api_hash.\n"
    )

    existing = _read_credentials_file_only(creds_path)
    if (
        existing is not None
        and (args.api_id is None or args.api_id == existing.api_id)
        and _confirm(
            f"Reuse existing API credentials (api_id={existing.api_id}) at {creds_path}?",
            default=True,
        )
    ):
        enforce_secure_file(creds_path)
        return existing

    api_id: int | None = args.api_id
    if api_id is not None and api_id <= 0:
        raise ConfigurationError(
            "Invalid --api-id (must be a positive integer).",
            remediation="Provide a valid integer api_id from https://my.telegram.org.",
        )

    while api_id is None:
        raw_id = _prompt("Enter Telegram api_id: ")
        try:
            parsed = int(raw_id)
            if parsed <= 0:
                raise ValueError
            api_id = parsed
        except ValueError:
            print("Invalid api_id. Enter a positive integer from https://my.telegram.org.", file=sys.stderr)

    api_hash = ""
    while len(api_hash) < 8:
        api_hash = _prompt_secret("Enter Telegram api_hash (input hidden): ")
        if len(api_hash) < 8:
            print("Invalid api_hash (expected at least 8 characters).", file=sys.stderr)

    creds = CredentialsConfig(
        api_id=api_id,
        api_hash=api_hash,
        phone=existing.phone if existing and existing.api_id == api_id else None,
    )
    save_credentials(creds, creds_path)
    print(f"Saved credentials securely (0600) to {creds_path}")
    return creds


async def _complete_2fa_login(client: Any, errors_mod: Any) -> None:
    for attempt in range(1, 4):
        password = _prompt_secret("Two-step verification enabled. Enter Telegram 2FA password (hidden): ")
        if not password:
            print("Password cannot be empty.", file=sys.stderr)
            continue
        try:
            await client.sign_in(password=password)
            return
        except errors_mod.PasswordHashInvalidError as exc:
            if attempt >= 3:
                raise ConfigurationError(
                    "Invalid Telegram 2FA password entered 3 times.",
                    remediation="Verify your two-step verification password and run `telegram-ctl login` again.",
                ) from exc
            print("Incorrect 2FA password. Please try again.", file=sys.stderr)
    raise ConfigurationError("Failed to verify Telegram 2FA password.")


async def _qr_login_flow(client: Any, errors_mod: Any) -> None:
    import qrcode

    qr = await client.qr_login()
    for attempt in range(1, 4):
        qr_img = qrcode.QRCode(border=1)
        qr_img.add_data(qr.url)
        qr_img.make(fit=True)
        print()
        qr_img.print_ascii(invert=True)
        print(
            "\nScan this QR code in Telegram on your phone:\n"
            "  Settings -> Devices -> Link Desktop Device\n"
            f"Waiting for scan (attempt {attempt}/3)..."
        )
        try:
            await qr.wait(timeout=45)
            return
        except errors_mod.SessionPasswordNeededError:
            await _complete_2fa_login(client, errors_mod)
            return
        except (TimeoutError, errors_mod.AuthTokenExpiredError, TypeError) as exc:
            if isinstance(exc, TypeError) and "Login token response" not in str(exc):
                raise
            if attempt < 3:
                print("\nQR code expired. Generating a fresh QR code...")
                await qr.recreate()
            else:
                raise NotAuthenticatedError(
                    "QR login timed out after 3 attempts.",
                    remediation="Re-run `telegram-ctl login --qr` or try `telegram-ctl login --phone`.",
                ) from exc


async def _phone_login_flow(
    client: Any,
    errors_mod: Any,
    creds: CredentialsConfig,
    creds_path: Path,
) -> None:
    phone = ""
    while not phone:
        phone = _prompt("Enter phone number in international format (e.g. +15551234567): ")
        if not phone:
            print("Phone number is required.", file=sys.stderr)

    if phone != creds.phone:
        updated = CredentialsConfig(api_id=creds.api_id, api_hash=creds.api_hash, phone=phone)
        save_credentials(updated, creds_path)

    sent = await client.send_code_request(phone)
    for attempt in range(1, 4):
        code = ""
        while not code:
            code = _prompt("Enter the login code sent to your Telegram app/SMS: ")

        try:
            await client.sign_in(phone=phone, code=code, phone_code_hash=sent.phone_code_hash)
            return
        except errors_mod.SessionPasswordNeededError:
            await _complete_2fa_login(client, errors_mod)
            return
        except errors_mod.PhoneCodeInvalidError as exc:
            if attempt >= 3:
                raise ConfigurationError(
                    "Invalid Telegram login code entered 3 times.",
                    remediation="Re-run `telegram-ctl login --phone` to request a new code.",
                ) from exc
            print("Invalid login code. Please try again.", file=sys.stderr)
        except errors_mod.PhoneCodeExpiredError as exc:
            raise NotAuthenticatedError(
                "The login code expired.",
                remediation="Re-run `telegram-ctl login --phone` to request a new code.",
            ) from exc


async def _run_login_async(args: argparse.Namespace) -> dict[str, Any]:
    from telethon import TelegramClient, errors
    from telethon.tl.functions.messages import GetDialogFiltersRequest

    data_dir = ensure_secure_dir(get_data_dir())
    creds_path = get_credentials_path(data_dir)
    session_base = get_session_path(data_dir)
    session_file = get_session_file_path(data_dir)

    creds = _build_credentials_for_login(args, creds_path)

    if args.qr:
        method = "qr"
    elif args.phone:
        method = "phone"
    else:
        choice = _prompt(
            "Choose login method:\n"
            "  [1] QR code (recommended — scan in Telegram app)\n"
            "  [2] Phone number + login code\n"
            "Select [1/2] (default 1): ",
            default="1",
        )
        method = "phone" if choice == "2" else "qr"

    old_umask = os.umask(0o077)
    client: Any = None
    try:
        client = TelegramClient(
            str(session_base),
            creds.api_id,
            creds.api_hash,
            flood_sleep_threshold=0,
        )
        await client.connect()
        already_authorized = await client.is_user_authorized()
        if already_authorized:
            me = await client.get_me()
            name = " ".join(p for p in (getattr(me, "first_name", None), getattr(me, "last_name", None)) if p)
            handle = f"@{me.username}" if getattr(me, "username", None) else f"id={getattr(me, 'id', '?')}"
            if not _confirm(
                f"Session is already authorized as {name or handle} ({handle}). Keep existing session?",
                default=True,
            ):
                await client.disconnect()
                _remove_session_files(session_file)
                client = TelegramClient(
                    str(session_base),
                    creds.api_id,
                    creds.api_hash,
                    flood_sleep_threshold=0,
                )
                await client.connect()
                already_authorized = False

        if not already_authorized:
            if method == "qr":
                await _qr_login_flow(client, errors)
            else:
                await _phone_login_flow(client, errors, creds, creds_path)

        for target_sec in (
            session_file,
            Path(f"{session_file}-journal"),
            Path(f"{session_file}-wal"),
            Path(f"{session_file}-shm"),
        ):
            enforce_secure_file(target_sec)

        me = await client.get_me()
        dialogs = await client.get_dialogs(limit=None)
        raw_filters = await client(GetDialogFiltersRequest())
        filters_list = getattr(raw_filters, "filters", raw_filters) or []
        folder_count = sum(1 for item in filters_list if type(item).__name__ != "DialogFilterDefault")
    finally:
        try:
            if client is not None:
                await client.disconnect()
        finally:
            os.umask(old_umask)
        for target_sec in (
            session_file,
            Path(f"{session_file}-journal"),
            Path(f"{session_file}-wal"),
            Path(f"{session_file}-shm"),
        ):
            enforce_secure_file(target_sec)

    full_name = " ".join(p for p in (getattr(me, "first_name", None), getattr(me, "last_name", None)) if p)
    return {
        "user_id": getattr(me, "id", None),
        "name": full_name or None,
        "username": getattr(me, "username", None),
        "dialog_count": len(dialogs),
        "folder_count": folder_count,
        "session_path": str(session_file),
    }


def _cmd_login(args: argparse.Namespace) -> int:
    summary = asyncio.run(_run_login_async(args))
    user_label = summary["name"] or "Authenticated User"
    if summary["username"]:
        user_label = f"{user_label} (@{summary['username']})"

    print(
        "\nLogin verified!\n"
        f"  Account:      {user_label} (id={summary['user_id']})\n"
        f"  Dialogs:      {summary['dialog_count']}\n"
        f"  Folders:      {summary['folder_count']}\n"
        f"  Session file: {summary['session_path']} (0600)\n\n"
        "Next steps:\n"
        "  telegram-ctl status            # Inspect safety mode, credentials, and index stats\n"
        "  telegram-ctl folders           # List folders & chat IDs for allow/deny scoping\n"
        "  telegram-ctl config --show     # Review or tighten policy (default: read_and_draft)\n"
        "  telegram-ctl sync --days 7     # Build local FTS5 search index\n"
    )
    return 0


def _build_service(
    *,
    policy: PolicyConfig,
    open_index_db: bool = True,
) -> tuple[Any, Any, IndexDB | None]:
    from .client import TelethonBackend
    from .service import TelegramService

    data_dir = get_data_dir()
    creds_path = get_credentials_path(data_dir)
    session_path = get_session_path(data_dir)
    session_file_path = get_session_file_path(data_dir)
    policy_path = get_policy_path(data_dir)
    downloads_dir = get_downloads_dir(data_dir)
    index_path = get_index_db_path(data_dir)

    index_db = IndexDB(index_path) if open_index_db else None
    backend = TelethonBackend(
        credentials_path=creds_path,
        session_path=session_path,
        policy=policy,
    )
    service = TelegramService(
        backend=backend,
        policy_engine=PolicyEngine(policy),
        index_db=index_db,  # type: ignore[arg-type]
        downloads_dir=downloads_dir,
        policy_path=policy_path,
        credentials_path=creds_path,
        session_file_path=session_file_path,
    )
    return service, backend, index_db


async def _collect_status_payload() -> tuple[dict[str, Any], bool]:
    data_dir = get_data_dir()
    creds_path = get_credentials_path(data_dir)
    session_file = get_session_file_path(data_dir)
    policy_path = get_policy_path(data_dir)
    index_path = get_index_db_path(data_dir)

    policy_valid = True
    policy_error: str | None = None
    try:
        policy = load_policy(policy_path)
    except ConfigurationError as exc:
        policy = PolicyConfig()
        policy_valid = False
        policy_error = str(exc)

    creds_state: dict[str, Any] = {
        "configured": False,
        "source": None,
        "path": str(creds_path),
        "api_id": None,
        "error": None,
    }
    env_creds = bool(os.environ.get("TELEGRAM_API_ID", "").strip() or os.environ.get("TELEGRAM_API_HASH", "").strip())
    if env_creds or creds_path.exists():
        try:
            creds = load_credentials(creds_path)
            creds_state["configured"] = True
            creds_state["source"] = "env" if env_creds else "file"
            creds_state["api_id"] = creds.api_id
        except TelegramMCPError as exc:
            creds_state["error"] = str(exc)

    if index_path.exists():
        try:
            with IndexDB(index_path) as db:
                index_stats = db.stats()
                index_stats["exists"] = True
        except Exception as exc:
            index_stats = {"exists": True, "db_path": str(index_path), "error": str(exc)}
    else:
        index_stats = {
            "exists": False,
            "db_path": str(index_path),
            "db_size_bytes": 0,
            "total_chats": 0,
            "total_messages": 0,
            "oldest_date_utc": None,
            "newest_date_utc": None,
        }

    session_state: dict[str, Any] = {
        "session_file_exists": session_file.exists(),
        "session_path": str(session_file),
        "authenticated": False,
        "online": False,
        "user": None,
        "note": None,
    }

    if creds_state["configured"] and session_file.exists():
        try:
            if index_path.exists():
                service, backend, idx_db = _build_service(policy=policy, open_index_db=True)
                try:
                    svc_status = await _maybe_await(service.status())
                finally:
                    await _maybe_await(backend.close())
                    if idx_db is not None:
                        idx_db.close()
            else:
                from .client import TelethonBackend

                backend = TelethonBackend(
                    credentials_path=creds_path,
                    session_path=get_session_path(data_dir),
                    policy=policy,
                )
                try:
                    svc_status = await backend.status_info()
                finally:
                    await backend.close()

            if isinstance(svc_status, dict):
                session_state["authenticated"] = bool(
                    svc_status.get("authenticated", svc_status.get("authorized", False))
                )
                session_state["online"] = bool(svc_status.get("connected", session_state["authenticated"]))
                session_state["user"] = svc_status.get("me") or svc_status.get("user") or svc_status.get("account")
                err_msg = svc_status.get("error") or svc_status.get("auth_error")
                if err_msg:
                    session_state["note"] = str(err_msg)
        except ImportError:
            session_state["note"] = "Service backend unavailable; could not probe live session."
        except Exception as exc:
            session_state["note"] = f"Offline or unauthenticated ({exc})"
    elif not creds_state["configured"]:
        session_state["note"] = "Credentials not configured. Run `telegram-ctl login`."
    elif not session_file.exists():
        session_state["note"] = "Session file not found. Run `telegram-ctl login`."

    payload = {
        "version": __version__,
        "data_dir": str(data_dir),
        "credentials": creds_state,
        "session": session_state,
        "policy": {
            "path": str(policy_path),
            "exists": policy_path.exists(),
            "valid": policy_valid,
            "error": policy_error,
            **policy.to_dict(),
        },
        "index_db": index_stats,
        "plugin": _get_antigravity_plugin_status(),
    }
    return payload, policy_valid


def _cmd_status(args: argparse.Namespace) -> int:
    payload, policy_valid = asyncio.run(_collect_status_payload())
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0 if policy_valid else 1

    creds = payload["credentials"]
    sess = payload["session"]
    pol = payload["policy"]
    idx = payload["index_db"]
    plugin = payload["plugin"]

    print(f"Antigravity Telegram MCP v{payload['version']}")
    print(f"Data directory: {payload['data_dir']}")

    if creds["configured"]:
        print(f"Credentials:    configured ({creds['source']}, api_id={creds['api_id']})")
    elif creds["error"]:
        print(f"Credentials:    ERROR ({creds['error']})")
    else:
        print(f"Credentials:    missing ({creds['path']})")

    if sess["authenticated"]:
        user_info = sess.get("user") or {}
        if isinstance(user_info, dict) and user_info:
            uname = f"@{user_info['username']}" if user_info.get("username") else ""
            label = " ".join(p for p in (user_info.get("name"), uname) if p) or f"id={user_info.get('id', '?')}"
            print(f"Session:        authenticated as {label}")
        else:
            print("Session:        authenticated")
    else:
        detail = sess.get("note") or "not authenticated"
        print(f"Session:        offline/unauthenticated ({detail})")

    if pol["valid"]:
        source_note = "policy.json" if pol["exists"] else "defaults (no policy.json)"
        print(f"Safety mode:    {pol['mode']} ({source_note})")
        print(
            "Policy scope:   "
            f"dms={pol['include_dms']} bots={pol['include_bots']} "
            f"groups={pol['include_groups']} channels={pol['include_channels']} "
            f"archived={pol['include_archived']}"
        )
        print(
            "Policy lists:   "
            f"allow_folders={pol['allow_folders']} allow_chats={pol['allow_chats']} "
            f"deny_chats={pol['deny_chats']} send_allowlist={pol['send_allowlist']}"
        )
        print(
            "Limits:         "
            f"max_media_mb={pol['max_media_download_mb']} "
            f"flood_wait_sleep={pol['flood_wait_auto_sleep_sec']}s "
            f"default_max_chars={pol['default_max_chars']}"
        )
    else:
        print(f"Safety policy:  INVALID ({pol['error']})")

    if idx.get("error"):
        print(f"Index DB:       ERROR ({idx['error']})")
    elif idx["exists"]:
        span = (
            f"{idx['oldest_date_utc']} .. {idx['newest_date_utc']}"
            if idx.get("oldest_date_utc")
            else "empty"
        )
        print(
            f"Index DB:       {idx['total_messages']} messages across {idx['total_chats']} chats "
            f"({idx['db_size_bytes']} bytes, {span})"
        )
    else:
        print(f"Index DB:       not created yet ({idx['db_path']})")

    if plugin["installed"]:
        exec_note = "ready" if plugin["runner_executable"] else "runner missing +x"
        print(f"Plugin install: installed at {plugin['path']} ({exec_note})")
    else:
        print(f"Plugin install: not installed at {plugin['path']}")

    return 0 if policy_valid else 1


def _run_doctor_checks() -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    # 1. Python version
    ver = sys.version_info
    ver_str = f"{ver.major}.{ver.minor}.{ver.micro}"
    if ver >= (3, 11):
        add("python_version", "PASS", f"Python {ver_str} (>= 3.11)")
    else:
        add("python_version", "FAIL", f"Python {ver_str} is below required >= 3.11")

    # 2. Core packages + optional cryptg
    for pkg in ("mcp", "telethon", "qrcode"):
        try:
            importlib.import_module(pkg)
            try:
                pkg_ver = importlib.metadata.version(pkg)
            except importlib.metadata.PackageNotFoundError:
                pkg_ver = "installed"
            add(f"pkg_{pkg}", "PASS", f"{pkg} ({pkg_ver})")
        except Exception as exc:
            add(f"pkg_{pkg}", "FAIL", f"Missing or broken dependency {pkg}: {exc}")

    if ver < (3, 14):
        try:
            importlib.import_module("cryptg")
            try:
                cryptg_ver = importlib.metadata.version("cryptg")
            except importlib.metadata.PackageNotFoundError:
                cryptg_ver = "installed"
            add("pkg_cryptg", "PASS", f"cryptg ({cryptg_ver})")
        except Exception:
            add("pkg_cryptg", "WARN", "Optional cryptg not installed (recommended on Python < 3.14)")
    else:
        add("pkg_cryptg", "PASS", "Optional on Python >= 3.14")

    # 3. SQLite FTS5
    try:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE VIRTUAL TABLE _doctor_fts USING fts5(content)")
        finally:
            conn.close()
        add("sqlite_fts5", "PASS", f"SQLite {sqlite3.sqlite_version} FTS5 available")
    except Exception as exc:
        add("sqlite_fts5", "FAIL", f"SQLite FTS5 unavailable: {exc}")

    # 4. Data dir & downloads dir permissions (0700)
    data_dir = get_data_dir()
    if data_dir.exists():
        if not data_dir.is_dir():
            add("data_dir", "FAIL", f"{data_dir} exists but is not a directory")
        else:
            st_status, st_detail = _inspect_mode(data_dir, 0o700)
            add("data_dir", st_status, f"{data_dir}: {st_detail}")
    else:
        add("data_dir", "WARN", f"{data_dir} not created yet (created as 0700 on login/config)")

    downloads_dir = get_downloads_dir(data_dir)
    if downloads_dir.exists():
        if not downloads_dir.is_dir():
            add("downloads_dir", "FAIL", f"{downloads_dir} exists but is not a directory")
        else:
            dl_status, dl_detail = _inspect_mode(downloads_dir, 0o700)
            add("downloads_dir", dl_status, f"{downloads_dir}: {dl_detail}")

    # 5. Credentials validity & 0600
    creds_path = get_credentials_path(data_dir)
    env_creds = bool(os.environ.get("TELEGRAM_API_ID", "").strip() or os.environ.get("TELEGRAM_API_HASH", "").strip())
    if creds_path.exists():
        perm_status, perm_detail = _inspect_mode(creds_path, 0o600)
        try:
            creds = load_credentials(creds_path)
            if perm_status == "FAIL":
                add("credentials_json", "FAIL", f"{creds_path}: {perm_detail}")
            elif perm_status == "WARN":
                add("credentials_json", "WARN", f"Valid (api_id={creds.api_id}); {perm_detail}")
            else:
                add("credentials_json", "PASS", f"Valid (api_id={creds.api_id}), 0600")
        except TelegramMCPError as exc:
            add("credentials_json", "FAIL", str(exc))
    elif env_creds:
        try:
            creds = load_credentials(creds_path)
            add("credentials_json", "PASS", f"Configured via environment variables (api_id={creds.api_id})")
        except TelegramMCPError as exc:
            add("credentials_json", "FAIL", str(exc))
    else:
        add("credentials_json", "WARN", f"{creds_path} not present yet (run `telegram-ctl login`)")

    # 6. Session file & sidecar permissions (0600)
    session_file = get_session_file_path(data_dir)
    if session_file.exists():
        perm_status, perm_detail = _inspect_mode(session_file, 0o600)
        if session_file.stat().st_size == 0:
            add("telegram_session", "WARN", f"{session_file} is empty; run `telegram-ctl login`")
        else:
            add("telegram_session", perm_status, f"{session_file}: {perm_detail}")
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(f"{session_file}{suffix}")
            if sidecar.exists():
                sc_status, sc_detail = _inspect_mode(sidecar, 0o600)
                if sc_status != "PASS":
                    add(f"telegram_session{suffix}", sc_status, f"{sidecar}: {sc_detail}")
    else:
        add("telegram_session", "WARN", f"{session_file} not present yet (run `telegram-ctl login`)")

    # 7. Policy validation & 0600
    policy_path = get_policy_path(data_dir)
    if policy_path.exists():
        perm_status, perm_detail = _inspect_mode(policy_path, 0o600)
        try:
            policy = load_policy(policy_path)
            if perm_status == "FAIL":
                add("policy_json", "FAIL", f"{policy_path}: {perm_detail}")
            elif perm_status == "WARN":
                add("policy_json", "WARN", f"Valid (mode={policy.mode.value}); {perm_detail}")
            else:
                add("policy_json", "PASS", f"Valid (mode={policy.mode.value}), 0600")
        except TelegramMCPError as exc:
            add("policy_json", "FAIL", str(exc))
    else:
        add("policy_json", "PASS", "Not written yet; using safe defaults (mode=read_and_draft)")

    # 8. Index DB FTS5 health (strictly read-only inspection)
    index_path = get_index_db_path(data_dir)
    if index_path.exists():
        idx_perm_status, idx_perm_detail = _inspect_mode(index_path, 0o600)
        if idx_perm_status == "FAIL":
            add("index_sqlite_perms", "FAIL", f"{index_path}: {idx_perm_detail}")
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{index_path}{suffix}")
            if sidecar.exists():
                sc_status, sc_detail = _inspect_mode(sidecar, 0o600)
                if sc_status == "FAIL":
                    add(f"index_sqlite{suffix}", "FAIL", f"{sidecar}: {sc_detail}")
        try:
            ro_uri = f"{index_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(ro_uri, uri=True)
            try:
                fts_exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='messages_fts'"
                ).fetchone()
                if fts_exists is None:
                    raise sqlite3.DatabaseError("messages_fts table missing")
                total_messages = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
                total_chats = conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0]
                conn.execute(
                    'SELECT rowid FROM messages_fts WHERE messages_fts MATCH \'"doctor_health_probe"\' LIMIT 1'
                ).fetchall()
            finally:
                conn.close()
            add(
                "index_sqlite",
                "WARN" if idx_perm_status == "WARN" else "PASS",
                f"FTS5 healthy ({total_messages} messages across {total_chats} chats)",
            )
        except Exception as exc:
            add("index_sqlite", "FAIL", f"Index DB error at {index_path}: {exc}")
    else:
        add("index_sqlite", "WARN", f"{index_path} not created yet (run `telegram-ctl sync`)")

    # 9. Antigravity plugin dir check
    plugin = _get_antigravity_plugin_status()
    if plugin["installed"] and plugin["runner_executable"]:
        add("antigravity_plugin", "PASS", f"Installed and executable at {plugin['path']}")
    elif plugin["installed"]:
        add("antigravity_plugin", "WARN", f"Installed at {plugin['path']} but run-mcp.sh is not executable")
    else:
        add("antigravity_plugin", "WARN", f"Not installed at {plugin['path']} (run ./install.sh)")

    return checks


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks = _run_doctor_checks()
    has_failure = any(item["status"] == "FAIL" for item in checks)
    if args.json:
        print(json.dumps({"ok": not has_failure, "checks": checks}, indent=2))
        return 1 if has_failure else 0

    name_width = max(len(c["check"]) for c in checks)
    print(f"{'CHECK':<{name_width}}  {'STATUS':<6}  DETAIL")
    print(f"{'-' * name_width}  {'-' * 6}  {'-' * 40}")
    for item in checks:
        print(f"{item['check']:<{name_width}}  {item['status']:<6}  {item['detail']}")

    passes = sum(1 for c in checks if c["status"] == "PASS")
    warns = sum(1 for c in checks if c["status"] == "WARN")
    fails = sum(1 for c in checks if c["status"] == "FAIL")
    print(f"\nSummary: {passes} PASS, {warns} WARN, {fails} FAIL")
    return 1 if has_failure else 0


def _cmd_config(args: argparse.Namespace) -> int:
    policy_path = get_policy_path()
    if getattr(args, "reset", False):
        policy = PolicyConfig()
        mutated = True
    else:
        policy = load_policy(policy_path)
        mutated = False
    raw = policy.to_dict()

    if args.mode is not None:
        raw["mode"] = args.mode
        mutated = True

    if args.clear_allow_chats:
        raw["allow_chats"] = []
        mutated = True
    if args.allow_chats:
        raw["allow_chats"] = _dedupe_extend(raw["allow_chats"], args.allow_chats)
        mutated = True

    if args.clear_deny_chats:
        raw["deny_chats"] = []
        mutated = True
    if args.deny_chats:
        raw["deny_chats"] = _dedupe_extend(raw["deny_chats"], args.deny_chats)
        mutated = True

    if args.clear_allow_folders:
        raw["allow_folders"] = []
        mutated = True
    if args.allow_folders:
        raw["allow_folders"] = _dedupe_extend(raw["allow_folders"], args.allow_folders)
        mutated = True

    if args.clear_send_allowlist:
        raw["send_allowlist"] = []
        mutated = True
    if args.send_allowlist:
        raw["send_allowlist"] = _dedupe_extend(raw["send_allowlist"], args.send_allowlist)
        mutated = True

    for flag_name, field_name in (
        ("include_dms", "include_dms"),
        ("include_bots", "include_bots"),
        ("include_groups", "include_groups"),
        ("include_channels", "include_channels"),
        ("include_archived", "include_archived"),
    ):
        val = getattr(args, flag_name)
        if val is not None:
            raw[field_name] = _parse_bool_flag(val)
            mutated = True

    if args.max_media_mb is not None:
        raw["max_media_download_mb"] = args.max_media_mb
        mutated = True
    if args.flood_wait_sleep is not None:
        raw["flood_wait_auto_sleep_sec"] = args.flood_wait_sleep
        mutated = True
    if args.default_max_chars is not None:
        raw["default_max_chars"] = args.default_max_chars
        mutated = True

    if mutated:
        updated = PolicyConfig.from_dict(raw)
        save_policy(updated, policy_path)
        effective = updated
    else:
        effective = policy

    payload = {
        "policy_path": str(policy_path),
        "saved": mutated or policy_path.exists(),
        **effective.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if mutated:
            print(f"Updated policy (0600) at {policy_path}:")
        elif not policy_path.exists():
            print(f"Effective defaults (no file yet at {policy_path}):")
        else:
            print(f"Current policy ({policy_path}):")
        print(json.dumps(effective.to_dict(), indent=2))
    return 0


async def _run_folders_async() -> dict[str, Any]:
    policy = load_policy()
    service, backend, _ = _build_service(policy=policy, open_index_db=False)
    try:
        folders_res = await _maybe_await(service.list_folders())
        chats_res = await _maybe_await(service.list_chats(limit=500))
    finally:
        await _maybe_await(backend.close())

    folders = folders_res.get("folders", folders_res) if isinstance(folders_res, dict) else folders_res
    chats = chats_res.get("chats", chats_res) if isinstance(chats_res, dict) else chats_res
    return {
        "folders": list(folders or []),
        "chats": list(chats or []),
    }


def _cmd_folders(args: argparse.Namespace) -> int:
    data = asyncio.run(_run_folders_async())
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    folders = data["folders"]
    chats = data["chats"]

    print("Telegram Folders:")
    if not folders:
        print("  (no custom folders)")
    else:
        for folder in folders:
            title = folder.get("title") or folder.get("name") or "?"
            fid = folder.get("id", folder.get("folder_id", "?"))
            count = folder.get("visible_chats_count", folder.get("chat_count"))
            unread = folder.get("unread_messages", folder.get("unread_count"))
            extra_parts = []
            if count is not None:
                extra_parts.append(f"visible_chats={count}")
            if unread is not None:
                extra_parts.append(f"unread={unread}")
            extra = f" ({', '.join(extra_parts)})" if extra_parts else ""
            print(f"  - {title} [id={fid}]{extra}")

    print("\nVisible Dialogs:")
    if not chats:
        print("  (no visible dialogs under current policy)")
        return 0

    headers = ("CHAT_ID", "TYPE", "USERNAME", "UNREAD", "TITLE", "FOLDERS")
    rows: list[tuple[str, str, str, str, str, str]] = []
    for chat in chats:
        uname = f"@{chat['username']}" if chat.get("username") else "-"
        folder_str = ", ".join(chat.get("folders") or []) or "-"
        rows.append(
            (
                str(chat.get("chat_id", "")),
                str(chat.get("chat_type", "")),
                uname,
                str(chat.get("unread_count", 0)),
                str(chat.get("title", "")),
                folder_str,
            )
        )

    widths = [len(h) for h in headers]
    for row in rows:
        for idx, col in enumerate(row):
            widths[idx] = min(max(widths[idx], len(col)), 42 if idx == 4 else 32)

    def fmt_row(cols: tuple[str, ...]) -> str:
        return "  ".join(
            (col[: w - 1] + "…" if len(col) > w else f"{col:<{w}}")
            for col, w in zip(cols, widths, strict=True)
        )
    print(fmt_row(headers))
    print(fmt_row(tuple("-" * w for w in widths)))
    for row in rows:
        print(fmt_row(row))
    return 0


async def _run_sync_async(args: argparse.Namespace) -> dict[str, Any]:
    policy = load_policy()
    service, backend, index_db = _build_service(policy=policy, open_index_db=True)
    try:
        kwargs: dict[str, Any] = {}
        if args.folder is not None:
            kwargs["folder"] = args.folder
        if args.chat is not None:
            kwargs["chat"] = args.chat
        if args.days is not None:
            kwargs["days"] = args.days
        if args.limit is not None:
            kwargs["limit_per_chat"] = args.limit
        if args.max_chats is not None:
            kwargs["max_chats"] = args.max_chats
        result = await _maybe_await(service.sync_index(**kwargs))
        return result if isinstance(result, dict) else {"result": result}
    finally:
        await _maybe_await(backend.close())
        if index_db is not None:
            index_db.close()


def _cmd_sync(args: argparse.Namespace) -> int:
    if not args.json:
        scope_parts = []
        if args.folder:
            scope_parts.append(f"folder={args.folder!r}")
        if args.chat:
            scope_parts.append(f"chat={args.chat!r}")
        if args.days is not None:
            scope_parts.append(f"days={args.days}")
        if args.limit is not None:
            scope_parts.append(f"limit_per_chat={args.limit}")
        if args.max_chats is not None:
            scope_parts.append(f"max_chats={args.max_chats}")
        scope_desc = ", ".join(scope_parts) if scope_parts else "all allowed chats"
        print(f"Syncing Telegram messages into local FTS5 index ({scope_desc})...", file=sys.stderr)

    result = asyncio.run(_run_sync_async(args))
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    synced_chats = result.get("chats_synced", result.get("synced_chats", "?"))
    synced_msgs = result.get("messages_indexed", result.get("messages_synced", result.get("messages_upserted", "?")))
    print(f"Sync complete: {synced_msgs} message(s) indexed across {synced_chats} chat(s).")
    for chat_row in result.get("chats") or []:
        title = chat_row.get("title") or chat_row.get("chat_id")
        cnt = chat_row.get("messages_indexed", 0)
        print(f"  - {title} ({chat_row.get('chat_id')}): +{cnt} message(s)")
    if result.get("errors"):
        print(f"Warnings/errors ({len(result['errors'])}):", file=sys.stderr)
        for err in result["errors"]:
            print(f"  - {err}", file=sys.stderr)
    return 0


def _match_indexed_chat(chat_meta: dict[str, Any], target: str) -> bool:
    norm = normalize_chat_identifier(target)
    if not norm:
        return False
    cid = int(chat_meta["chat_id"])
    cid_str = str(cid)
    if norm == cid_str:
        return True
    if cid <= -1_000_000_000_000:
        internal_str = str(abs(cid) - 1_000_000_000_000)
        if norm in {internal_str, cid_str}:
            return True
    elif cid_str.startswith("-100") and norm in {cid_str[4:], f"-100{cid_str[4:]}"}:
        return True
    uname = (chat_meta.get("username") or "").lstrip("@").casefold()
    if uname and norm == uname:
        return True
    title = (chat_meta.get("title") or "").strip().casefold()
    return bool(title and (norm == title or norm in title))


def _resolve_offline_allowed_chat_ids(
    indexed_chats: list[dict[str, Any]],
    engine: PolicyEngine,
    chat_filter: str | None,
) -> list[int]:
    allowed_ids: list[int] = []
    blocked_matches: list[tuple[int, str]] = []

    for chat in indexed_chats:
        cid = int(chat["chat_id"])
        allowed, reason = engine.is_chat_allowed(
            chat_id=cid,
            username=chat.get("username"),
            chat_type=str(chat.get("chat_type") or ""),
            archived=bool(chat.get("archived", False)),
            folder_names=chat.get("folders") or [],
            is_self=bool(chat.get("is_self", False)),
        )
        if chat_filter is not None:
            if not _match_indexed_chat(chat, chat_filter):
                continue
            if not allowed:
                blocked_matches.append((cid, reason))
                continue
            allowed_ids.append(cid)
        elif allowed:
            allowed_ids.append(cid)

    if chat_filter is not None and not allowed_ids and blocked_matches:
        cid, reason = blocked_matches[0]
        raise PolicyViolationError(
            f"Access to indexed chat {cid} denied: {reason}",
            remediation="Update allow/deny rules via `telegram-ctl config` if this chat should be searchable.",
        )

    return allowed_ids


def _cmd_search(args: argparse.Namespace) -> int:
    index_path = get_index_db_path()
    if not index_path.exists():
        print(
            f"Local FTS5 index not found at {index_path}. Run `telegram-ctl sync` first.",
            file=sys.stderr,
        )
        return 1

    policy = load_policy()
    engine = PolicyEngine(policy)

    with IndexDB(index_path) as db:
        stats = db.stats()
        allowed_chat_ids = _resolve_offline_allowed_chat_ids(
            stats["chats"],
            engine,
            args.chat,
        )
        hits = db.search(
            args.query,
            chat_ids=allowed_chat_ids,
            folder=args.folder,
            since=args.since,
            until=args.until,
            limit=args.limit,
        )

    if args.json:
        print(json.dumps({"query": args.query, "count": len(hits), "results": hits}, indent=2))
        return 0

    if not hits:
        print(f"No indexed messages matched {args.query!r}.")
        return 0

    print(f"Found {len(hits)} match(es) for {args.query!r}:")
    for idx, hit in enumerate(hits, start=1):
        chat_label = hit.get("chat_title") or str(hit.get("chat_id"))
        sender_label = hit.get("sender_name") or (
            f"@{hit['sender_username']}" if hit.get("sender_username") else str(hit.get("sender_id") or "?")
        )
        date_str = hit.get("date_utc") or "?"
        fwd_part = (
            f" [fwd orig: {hit['fwd_orig_date_utc']}]"
            if hit.get("fwd_orig_date_utc")
            else ""
        )
        link_part = f" | {hit['permalink']}" if hit.get("permalink") else ""
        snippet = (hit.get("snippet") or hit.get("text") or "").replace("\n", " ").strip()
        print(f"\n[{idx}] {chat_label} — {sender_label} @ {date_str}{fwd_part}{link_part}")
        if snippet:
            print(f"    {snippet}")
    return 0


async def _remote_logout_async(creds: CredentialsConfig, session_base: Path) -> tuple[bool, str | None]:
    from telethon import TelegramClient

    client = TelegramClient(
        str(session_base),
        creds.api_id,
        creds.api_hash,
        flood_sleep_threshold=0,
    )
    try:
        await client.connect()
        if not await client.is_user_authorized():
            return False, "Session was already deauthorized on Telegram servers."
        ok = await client.log_out()
        return bool(ok), None
    finally:
        await client.disconnect()


def _cmd_logout(args: argparse.Namespace) -> int:
    data_dir = get_data_dir()
    creds_path = get_credentials_path(data_dir)
    session_base = get_session_path(data_dir)
    session_file = get_session_file_path(data_dir)
    index_path = get_index_db_path(data_dir)

    if session_file.exists():
        creds = _read_credentials_file_only(creds_path)
        if creds is None:
            try:
                creds = load_credentials(creds_path)
            except TelegramMCPError:
                creds = None

        if creds is not None:
            try:
                logged_out, note = asyncio.run(_remote_logout_async(creds, session_base))
                if logged_out:
                    print("Logged out session on Telegram servers.")
                elif note:
                    print(note)
            except Exception as exc:
                print(
                    f"Warning: could not notify Telegram servers during logout ({exc}); "
                    "removing local session files anyway.",
                    file=sys.stderr,
                )
        else:
            print(
                "Warning: credentials unavailable; removing local session files without remote log_out().",
                file=sys.stderr,
            )

        removed_sess = _remove_session_files(session_file)
        for path in removed_sess:
            print(f"Removed {path}")
    else:
        print(f"No session file found at {session_file}.")

    if args.purge:
        targets = [
            p
            for p in (
                creds_path,
                index_path,
                Path(f"{index_path}-wal"),
                Path(f"{index_path}-shm"),
            )
            if p.exists()
        ]
        if not targets:
            print("No credentials or local index files to purge.")
            return 0
        if not args.yes and not _confirm(
            f"Permanently delete credentials and local index ({len(targets)} file(s))?",
            default=False,
        ):
            print("Purge cancelled (session files were removed).")
            return 0
        for path in targets:
            path.unlink()
            print(f"Removed {path}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="telegram-ctl",
        description="CLI management utility for the Antigravity Telegram MCP plugin.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=__version__,
    )

    subparsers = parser.add_subparsers(dest="command")

    # login
    login_p = subparsers.add_parser("login", help="Configure API credentials and sign in via QR or phone.")
    auth_grp = login_p.add_mutually_exclusive_group()
    auth_grp.add_argument("--qr", action="store_true", help="Authenticate by scanning a terminal QR code.")
    auth_grp.add_argument("--phone", action="store_true", help="Authenticate with phone number and login code.")
    login_p.add_argument("--api-id", type=int, default=None, help="Telegram numeric api_id from my.telegram.org.")

    # status
    status_p = subparsers.add_parser("status", help="Show auth state, safety policy, index stats, and install status.")
    status_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # doctor
    doctor_p = subparsers.add_parser("doctor", help="Run dependency, permission, policy, and FTS5 diagnostics.")
    doctor_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # config
    config_p = subparsers.add_parser("config", help="Inspect or update local safety mode and chat scoping policy.")
    config_p.add_argument("--show", action="store_true", help="Display current policy configuration.")
    config_p.add_argument(
        "--reset",
        action="store_true",
        help="Reset policy.json to safe defaults before applying any updates (repairs corrupted files).",
    )
    config_p.add_argument(
        "--mode",
        choices=[m.value for m in SafetyMode],
        default=None,
        help="Set safety mode.",
    )
    config_p.add_argument("--allow-chat", action="append", dest="allow_chats", help="Add chat ID/@username to allow_chats.")
    config_p.add_argument("--clear-allow-chats", action="store_true", help="Clear allow_chats before applying updates.")
    config_p.add_argument("--deny-chat", action="append", dest="deny_chats", help="Add chat ID/@username to deny_chats.")
    config_p.add_argument("--clear-deny-chats", action="store_true", help="Clear deny_chats before applying updates.")
    config_p.add_argument("--allow-folder", action="append", dest="allow_folders", help="Add folder name to allow_folders.")
    config_p.add_argument("--clear-allow-folders", action="store_true", help="Clear allow_folders before applying updates.")
    config_p.add_argument("--send-allow", action="append", dest="send_allowlist", help="Add chat ID/@username/'me' to send_allowlist.")
    config_p.add_argument("--clear-send-allowlist", action="store_true", help="Clear send_allowlist before applying updates.")
    config_p.add_argument("--include-dms", choices=["true", "false"], default=None)
    config_p.add_argument("--include-bots", choices=["true", "false"], default=None)
    config_p.add_argument("--include-groups", choices=["true", "false"], default=None)
    config_p.add_argument("--include-channels", choices=["true", "false"], default=None)
    config_p.add_argument("--include-archived", choices=["true", "false"], default=None)
    config_p.add_argument("--max-media-mb", type=int, default=None, help="Max media download size in MB (1..2048).")
    config_p.add_argument("--flood-wait-sleep", type=int, default=None, help="Auto-sleep cap for FloodWait in sec (0..120).")
    config_p.add_argument("--default-max-chars", type=int, default=None, help="Default message truncation limit (100..50000).")
    config_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # folders
    folders_p = subparsers.add_parser("folders", help="List Telegram folders and visible dialogs with IDs.")
    folders_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # sync
    sync_p = subparsers.add_parser("sync", help="Sync messages into the local SQLite FTS5 search index.")
    sync_p.add_argument("--folder", default=None, help="Only sync chats in this Telegram folder.")
    sync_p.add_argument("--chat", default=None, help="Only sync a single chat (ID, @username, or title).")
    sync_p.add_argument("--days", type=int, default=None, help="Sync messages from the last N days.")
    sync_p.add_argument("--limit", type=int, default=None, help="Maximum messages per chat to sync.")
    sync_p.add_argument("--max-chats", type=int, default=None, help="Maximum number of chats to sync.")
    sync_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # search
    search_p = subparsers.add_parser("search", help="Search the local offline FTS5 index (enforcing policy).")
    search_p.add_argument("query", help="Search query text, cashtag, pair, or phrase.")
    search_p.add_argument("--folder", default=None, help="Filter to a Telegram folder.")
    search_p.add_argument("--chat", default=None, help="Filter to a chat ID, @username, or title.")
    search_p.add_argument("--since", default=None, help="Lower UTC ISO-8601 date/timestamp bound.")
    search_p.add_argument("--until", default=None, help="Upper UTC ISO-8601 date/timestamp bound.")
    search_p.add_argument("--limit", type=int, default=20, help="Maximum results to return (default: 20).")
    search_p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # logout
    logout_p = subparsers.add_parser("logout", help="Log out Telegram session and remove local session files.")
    logout_p.add_argument("--purge", action="store_true", help="Also delete credentials.json and index.sqlite.")
    logout_p.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt for --purge.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    handlers = {
        "login": _cmd_login,
        "status": _cmd_status,
        "doctor": _cmd_doctor,
        "config": _cmd_config,
        "folders": _cmd_folders,
        "sync": _cmd_sync,
        "search": _cmd_search,
        "logout": _cmd_logout,
    }
    handler = handlers[args.command]

    try:
        return handler(args)
    except TelegramMCPError as exc:
        print(f"Error [{exc.error_type}]: {exc}", file=sys.stderr)
        if exc.remediation:
            print(f"Hint: {exc.remediation}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error [invalid_input]: {exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"Error [sqlite_error]: {exc}", file=sys.stderr)
        return 1
    except EOFError:
        print("Error: unexpected end of input.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    except Exception as exc:
        # Handle Telethon RPCError cleanly without traceback noise
        if type(exc).__module__.startswith("telethon.errors"):
            print(f"Error [telegram_rpc]: {exc}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    raise SystemExit(main())
