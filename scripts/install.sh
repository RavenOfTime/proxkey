#!/usr/bin/env bash
#
# install.sh - build proxkey and register the Chrome native-messaging host.
#
# Usage:
#   ./scripts/install.sh [CHROME_EXTENSION_ID]
#
# Re-runnable: safe to execute repeatedly (e.g. after changing the extension ID).

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_NAME="com.raven.proxkey"
MANIFEST_DIR="$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
MANIFEST_PATH="$MANIFEST_DIR/$HOST_NAME.json"

info() { printf '\033[1;34m==>\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$1" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$1" >&2; exit 1; }

# --- locate Go ---------------------------------------------------------------

GO_BIN="${GO_BIN:-}"
if [[ -z "$GO_BIN" ]]; then
  if command -v go >/dev/null 2>&1; then
    GO_BIN="$(command -v go)"
  elif [[ -x /opt/homebrew/bin/go ]]; then
    GO_BIN=/opt/homebrew/bin/go
  elif [[ -x /usr/local/go/bin/go ]]; then
    GO_BIN=/usr/local/go/bin/go
  else
    die "Go toolchain not found. Install Go (brew install go) or set GO_BIN=/path/to/go."
  fi
fi
info "Using Go: $GO_BIN ($("$GO_BIN" version))"

# --- build -------------------------------------------------------------------

INSTALL_DIR="/usr/local/bin"
if [[ ! -d "$INSTALL_DIR" ]] || [[ ! -w "$INSTALL_DIR" ]]; then
  INSTALL_DIR="$HOME/bin"
  mkdir -p "$INSTALL_DIR"
  warn "/usr/local/bin is not writable; installing to $INSTALL_DIR instead."
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) warn "Add it to your PATH:  echo 'export PATH=\"\$HOME/bin:\$PATH\"' >> ~/.zshrc" ;;
  esac
fi

BINARY="$INSTALL_DIR/proxkey"
info "Building proxkey -> $BINARY"
# cgo is required: the Keychain integration calls Security.framework directly so
# that token secrets never appear in a process argument list. That needs the
# Xcode command line tools (xcode-select --install).
( cd "$REPO_ROOT" && CGO_ENABLED=1 "$GO_BIN" build -trimpath -o "$BINARY" ./cmd/proxkey )
chmod 755 "$BINARY"
info "Built $("$BINARY" version)"

# --- extension ID ------------------------------------------------------------

EXT_ID="${1:-}"
if [[ -z "$EXT_ID" ]]; then
  # Reuse the previously registered ID when re-running.
  if [[ -f "$MANIFEST_PATH" ]]; then
    PREV_ID="$(sed -n 's|.*chrome-extension://\([a-p]*\)/.*|\1|p' "$MANIFEST_PATH" | head -1)"
  else
    PREV_ID=""
  fi
  if [[ -n "$PREV_ID" ]]; then
    read -r -p "Chrome extension ID [$PREV_ID]: " EXT_ID
    EXT_ID="${EXT_ID:-$PREV_ID}"
  else
    echo "Find the ID at chrome://extensions (enable Developer mode)."
    read -r -p "Chrome extension ID: " EXT_ID
  fi
fi

[[ -n "$EXT_ID" ]] || die "A Chrome extension ID is required to register the native host."
if [[ ! "$EXT_ID" =~ ^[a-p]{32}$ ]]; then
  warn "'$EXT_ID' does not look like a normal 32-character Chrome extension ID; continuing anyway."
fi

# --- native messaging manifest ----------------------------------------------

info "Writing native host manifest -> $MANIFEST_PATH"
mkdir -p "$MANIFEST_DIR"
cat > "$MANIFEST_PATH" <<EOF
{
  "name": "$HOST_NAME",
  "description": "proxkey native host",
  "path": "$BINARY",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXT_ID/"
  ]
}
EOF
chmod 644 "$MANIFEST_PATH"

info "Registered native host '$HOST_NAME' for chrome-extension://$EXT_ID/"
echo
echo "  Binary:   $BINARY"
echo "  Manifest: $MANIFEST_PATH"
echo
echo "Restart Chrome for the native host registration to take effect."

# --- optional setup ----------------------------------------------------------

if [[ -t 0 ]]; then
  read -r -p "Run 'proxkey setup' now? [Y/n]: " RUN_SETUP
  case "${RUN_SETUP:-y}" in
    [Yy]*|"") "$BINARY" setup ;;
    *) echo "Skipped. Run '$BINARY setup' when you are ready." ;;
  esac
else
  echo "Run '$BINARY setup' to configure your Proxmox endpoints."
fi
