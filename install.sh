#!/bin/sh
# Install or upgrade laplus for the current user. Re-run after every change.
set -eu
cd "$(dirname "$0")"

BIN="$HOME/.local/laplus/bin"
STATE="$HOME/.laplus"
PLIST="$HOME/Library/LaunchAgents/local.laplus.plist"
mkdir -p "$BIN"
mkdir -p -m 700 "$STATE"

echo "== tests"
uv run --quiet pytest -q

echo "== package"
uv tool install --quiet --force --reinstall .
TOOL_BIN="$(uv tool dir)/laplus/bin"

echo "== Touch ID helper"
swiftc -O touchid/laplus-touchid.swift -o "$BIN/laplus-touchid"

echo "== op shim"
ln -sf "$TOOL_BIN/laplus-shim" "$BIN/op"

echo "== launch agent"
sed -e "s|@LAPLUS_BIN@|$TOOL_BIN/laplus|" -e "s|@HOME@|$HOME|g" launchd/local.laplus.plist.in > "$PLIST"
launchctl bootout "gui/$(id -u)/local.laplus" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1
"$TOOL_BIN/laplus" status

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo
     echo "Put the shim first on PATH (new shells, including Claude Code sessions, pick it up):"
     echo "  echo 'export PATH=\"\$HOME/.local/laplus/bin:\$PATH\"' >> ~/.zshrc" ;;
esac
