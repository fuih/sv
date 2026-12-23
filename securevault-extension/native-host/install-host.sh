#!/bin/bash
# SecureVault Native Messaging Host Installer (Linux / macOS)
# Registers com.securevault.app for Chrome, Chromium, Brave, and Edge.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_NAME="com.securevault.app"
HOST_BIN_NAME="securevault-native-host"

case "$(uname -s)" in
  Linux*)
    BROWSER_DIRS=(
      "$HOME/.config/google-chrome/NativeMessagingHosts"
      "$HOME/.config/chromium/NativeMessagingHosts"
      "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
      "$HOME/.config/microsoft-edge/NativeMessagingHosts"
    )
    ;;
  Darwin*)
    BROWSER_DIRS=(
      "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
      "$HOME/Library/Application Support/Chromium/NativeMessagingHosts"
      "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
      "$HOME/Library/Application Support/Microsoft Edge/NativeMessagingHosts"
    )
    ;;
  MINGW*|CYGWIN*|MSYS*)
    echo "For Windows, please run install-host.bat instead."
    exit 1
    ;;
  *)
    echo "Unsupported OS: $(uname -s)"
    exit 1
    ;;
esac

echo "================================================"
echo "  SecureVault Native Messaging Host Installer"
echo "================================================"
echo ""

# Locate the securevault-native-host binary
HOST_PATH=""
for candidate in \
  "$SCRIPT_DIR/$HOST_BIN_NAME" \
  "$SCRIPT_DIR/../../securevault-app/src-tauri/target/release/$HOST_BIN_NAME" \
  "/usr/local/bin/$HOST_BIN_NAME" \
  "/usr/bin/$HOST_BIN_NAME" \
  "$(command -v "$HOST_BIN_NAME" 2>/dev/null || true)"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    HOST_PATH="$(cd "$(dirname "$candidate")" && pwd)/$(basename "$candidate")"
    break
  fi
done

if [ -z "$HOST_PATH" ]; then
  read -p "Path to $HOST_BIN_NAME binary: " HOST_PATH
fi

if [ ! -x "$HOST_PATH" ]; then
  echo "Error: '$HOST_PATH' does not exist or is not executable."
  echo "Build it first with: cd securevault-app/src-tauri && cargo build --release --bin $HOST_BIN_NAME"
  exit 1
fi

EXTENSION_ID="${1:-}"
if [ -z "$EXTENSION_ID" ]; then
  read -p "Enter your browser extension ID: " EXTENSION_ID
fi

if [ -z "$EXTENSION_ID" ]; then
  echo "Error: Extension ID is required."
  exit 1
fi

HOST_MANIFEST=$(cat <<EOF
{
  "name": "$HOST_NAME",
  "description": "SecureVault Password Manager Native Messaging Host",
  "path": "$HOST_PATH",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXTENSION_ID/"
  ]
}
EOF
)

INSTALLED=0
for dir in "${BROWSER_DIRS[@]}"; do
  parent_dir="$(dirname "$dir")"
  if [ -d "$parent_dir" ]; then
    mkdir -p "$dir"
    printf '%s\n' "$HOST_MANIFEST" > "$dir/$HOST_NAME.json"
    echo "✓ Installed manifest at: $dir/$HOST_NAME.json"
    INSTALLED=1
  fi
done

if [ "$INSTALLED" -eq 0 ]; then
  DEFAULT_DIR="${BROWSER_DIRS[0]}"
  mkdir -p "$DEFAULT_DIR"
  printf '%s\n' "$HOST_MANIFEST" > "$DEFAULT_DIR/$HOST_NAME.json"
  echo "✓ Installed manifest at: $DEFAULT_DIR/$HOST_NAME.json"
fi

echo ""
echo "Native host binary: $HOST_PATH"
echo "Installation complete! Restart your browser for changes to take effect."
