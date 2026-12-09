#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOURCE_ROOT="$SCRIPT_DIR"

DEFAULT_PLUGINS_DIR="${ANTIGRAVITY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}"
TARGET_DIR="$DEFAULT_PLUGINS_DIR/telegram"
SYMLINK_CTL=0

usage() {
    cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Install the Telegram plugin runtime files into Antigravity's plugins directory
and warm the isolated Python virtualenv.

Options:
  --dir <path>      Target installation directory
                    (default: ${ANTIGRAVITY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/telegram)
  --symlink-ctl     Symlink telegram-ctl into ~/.local/bin/telegram-ctl
  -h, --help        Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --symlink-ctl)
            SYMLINK_CTL=1
            shift
            ;;
        --dir)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                printf '%s\n' "Error: --dir requires a non-empty path." >&2
                exit 2
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '%s\n' "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

mkdir -p "$TARGET_DIR"
TARGET_DIR=$(CDPATH= cd -- "$TARGET_DIR" && pwd)

if [ "$SOURCE_ROOT" = "$TARGET_DIR" ]; then
    printf '%s\n' "Error: target directory cannot be the source repository itself: $TARGET_DIR" >&2
    exit 1
fi

printf '%s\n' "Installing Antigravity Telegram plugin to: $TARGET_DIR"

for dir_name in assets scripts rules skills src; do
    if [ -d "$SOURCE_ROOT/$dir_name" ]; then
        rm -rf "$TARGET_DIR/$dir_name"
        cp -R "$SOURCE_ROOT/$dir_name" "$TARGET_DIR/$dir_name"
    fi
done

for file_name in plugin.json mcp_config.json pyproject.toml README.md SECURITY.md LICENSE; do
    if [ -f "$SOURCE_ROOT/$file_name" ]; then
        cp "$SOURCE_ROOT/$file_name" "$TARGET_DIR/$file_name"
    fi
done

# Strip any dev/cache/session artifacts that should never be in the installed plugin dir
find "$TARGET_DIR" \( -name '__pycache__' -o -name '.pytest_cache' -o -name '.ruff_cache' -o -name 'downloads' \) -type d -prune -exec rm -rf {} +
find "$TARGET_DIR" \( -name '*.pyc' -o -name '*.pyo' -o -name '.DS_Store' -o -name '*.session*' -o -name 'credentials.json' -o -name 'policy.json' -o -name 'index.sqlite*' \) -type f -delete

chmod 0755 "$TARGET_DIR/scripts/run-mcp.sh" "$TARGET_DIR/scripts/telegram-ctl"

printf '%s\n' "Warming isolated Python environment..."
VERSION_OUTPUT=$("$TARGET_DIR/scripts/telegram-ctl" --version)
printf '%s\n' "telegram-ctl version: $VERSION_OUTPUT"

CTL_CMD="$TARGET_DIR/scripts/telegram-ctl"
if [ "$SYMLINK_CTL" -eq 1 ]; then
    LOCAL_BIN="$HOME/.local/bin"
    mkdir -p "$LOCAL_BIN"
    ln -sfn "$TARGET_DIR/scripts/telegram-ctl" "$LOCAL_BIN/telegram-ctl"
    printf '%s\n' "Symlinked CLI: $LOCAL_BIN/telegram-ctl -> $TARGET_DIR/scripts/telegram-ctl"
    CTL_CMD="telegram-ctl"
fi

cat <<EOF

Installation complete!

Next steps:
  1. Authenticate your Telegram account (QR code recommended):
       $CTL_CMD login --qr

  2. Optional: configure safety mode & chat scoping (defaults to read_and_draft):
       $CTL_CMD config --show
       $CTL_CMD folders

  3. In Antigravity, open Customizations -> Plugins -> Telegram and enable/reload it.

Runtime credentials, session, policy, and local FTS5 index are stored privately in:
  ${TELEGRAM_MCP_DATA_DIR:-$HOME/.config/antigravity-telegram}
EOF
