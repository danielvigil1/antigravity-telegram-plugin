#!/bin/sh
set -eu

if [ -n "${PLUGIN_ROOT:-}" ]; then
    PLUGIN_ROOT=$(CDPATH= cd -- "$PLUGIN_ROOT" && pwd)
else
    SELF_PATH="$0"
    case "$SELF_PATH" in
        */*) ;;
        *)
            RESOLVED_CMD=$(command -v -- "$SELF_PATH" 2>/dev/null || true)
            [ -n "$RESOLVED_CMD" ] && SELF_PATH="$RESOLVED_CMD"
            ;;
    esac
    while [ -L "$SELF_PATH" ]; do
        LINK_TARGET=$(readlink "$SELF_PATH" 2>/dev/null || true)
        [ -n "$LINK_TARGET" ] || break
        case "$LINK_TARGET" in
            /*) SELF_PATH="$LINK_TARGET" ;;
            *) SELF_PATH="$(dirname -- "$SELF_PATH")/$LINK_TARGET" ;;
        esac
    done
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$SELF_PATH")" && pwd)
    PLUGIN_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
fi

PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export PATH

VENV_DIR="${TELEGRAM_MCP_VENV_DIR:-$HOME/.cache/antigravity-telegram/venv}"
VENV_PYTHON="$VENV_DIR/bin/python"
HASH_FILE="$VENV_DIR/.installed-hash"
PYPROJECT_FILE="$PLUGIN_ROOT/pyproject.toml"
export PYTHONPATH="$PLUGIN_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

if command -v shasum >/dev/null 2>&1; then
    TARGET_HASH=$(shasum -a 256 "$PYPROJECT_FILE" | awk '{print $1}')
elif command -v sha256sum >/dev/null 2>&1; then
    TARGET_HASH=$(sha256sum "$PYPROJECT_FILE" | awk '{print $1}')
else
    TARGET_HASH=$(cksum "$PYPROJECT_FILE" | awk '{print $1 "-" $2}')
fi

# Fast path: skip uv/pip completely when the virtualenv already matches pyproject.toml
if [ -x "$VENV_PYTHON" ] && [ -f "$HASH_FILE" ]; then
    IFS= read -r CURRENT_HASH < "$HASH_FILE" || CURRENT_HASH=""
    if [ "$CURRENT_HASH" = "$TARGET_HASH" ]; then
        exec "$VENV_PYTHON" -m telegram_mcp.server ${1+"$@"}
    fi
fi

VENV_PARENT=$(dirname -- "$VENV_DIR")
mkdir -p "$VENV_PARENT"
LOCK_DIR="${VENV_DIR}.lock"
LOCK_PID_FILE="$LOCK_DIR/pid"

WAIT_COUNT=0
while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    if [ -f "$LOCK_PID_FILE" ]; then
        IFS= read -r LOCK_PID < "$LOCK_PID_FILE" || LOCK_PID=""
        if [ -n "$LOCK_PID" ] && ! kill -0 "$LOCK_PID" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    WAIT_COUNT=$((WAIT_COUNT + 1))
    if [ "$WAIT_COUNT" -ge 120 ]; then
        printf '%s\n' "Timed out waiting for virtualenv lock: $LOCK_DIR" >&2
        exit 1
    fi
    sleep 1
done
printf '%s\n' "$$" > "$LOCK_PID_FILE" 2>/dev/null || true

cleanup_lock() {
    rm -f "$LOCK_PID_FILE" 2>/dev/null || true
    rmdir "$LOCK_DIR" 2>/dev/null || true
}
trap cleanup_lock EXIT INT TERM

NEED_INSTALL=1
if [ -x "$VENV_PYTHON" ] && [ -f "$HASH_FILE" ]; then
    IFS= read -r CURRENT_HASH < "$HASH_FILE" || CURRENT_HASH=""
    if [ "$CURRENT_HASH" = "$TARGET_HASH" ]; then
        NEED_INSTALL=0
    fi
fi

if [ "$NEED_INSTALL" -eq 1 ]; then
    printf '%s\n' "[telegram-mcp] Bootstrapping Python runtime in $VENV_DIR..." >&2
    if command -v uv >/dev/null 2>&1; then
        if [ ! -x "$VENV_PYTHON" ]; then
            if uv python find --no-project 3.12 >/dev/null 2>&1; then
                uv venv --no-project --python 3.12 "$VENV_DIR" 1>&2
            else
                uv venv --no-project "$VENV_DIR" 1>&2
            fi
        fi
        if ! uv pip install --python "$VENV_PYTHON" --quiet "$PLUGIN_ROOT" 1>&2; then
            if uv python find --no-project 3.12 >/dev/null 2>&1; then
                uv venv --no-project --clear --python 3.12 "$VENV_DIR" 1>&2
            else
                uv venv --no-project --clear "$VENV_DIR" 1>&2
            fi
            uv pip install --python "$VENV_PYTHON" --quiet "$PLUGIN_ROOT" 1>&2
        fi
    else
        if ! command -v python3 >/dev/null 2>&1; then
            printf '%s\n' "[telegram-mcp] Error: neither 'uv' nor 'python3' was found in PATH." >&2
            exit 1
        fi
        if [ ! -x "$VENV_PYTHON" ]; then
            python3 -m venv "$VENV_DIR" 1>&2
        fi
        if ! "$VENV_PYTHON" -m pip install --quiet "$PLUGIN_ROOT" 1>&2; then
            python3 -m venv --clear "$VENV_DIR" 1>&2
            "$VENV_PYTHON" -m pip install --quiet "$PLUGIN_ROOT" 1>&2
        fi
    fi

    TMP_HASH_FILE="$VENV_DIR/.installed-hash.tmp.$$"
    printf '%s\n' "$TARGET_HASH" > "$TMP_HASH_FILE"
    mv -f "$TMP_HASH_FILE" "$HASH_FILE"
fi

cleanup_lock
trap - EXIT INT TERM

exec "$VENV_PYTHON" -m telegram_mcp.server ${1+"$@"}
