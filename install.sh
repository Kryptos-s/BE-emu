#!/usr/bin/env bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${GAME_DIR:-}" ]; then
    for d in "$HOME/.local/share/Steam/steamapps/common/War Thunder" \
             "$HOME/.steam/steam/steamapps/common/War Thunder"; do
        [ -d "$d/linux64" ] && GAME_DIR="$d" && break
    done
fi
GAME_DIR="${GAME_DIR:-$HOME/.local/share/Steam/steamapps/common/War Thunder}"
LINUX64="$GAME_DIR/linux64"
TARGET="$LINUX64/BEClient_x64.so"

[ -f "$TARGET" ] || { echo "not found: $TARGET" >&2; exit 1; }

mode="${1:-keyex}"
case "$mode" in
  probe) SO="$SRC/be_emu_probe.so" ;;
  keyex) SO="$SRC/be_emu.so" ;;
  *) echo "usage: $0 [probe|keyex]" >&2; exit 2 ;;
esac
[ -f "$SO" ] || { echo "missing $SO (run make)" >&2; exit 1; }

if pgrep -x aces >/dev/null 2>&1; then
    echo "aces is running; close the game before installing" >&2
    exit 1
fi

[ -f "$TARGET.orig" ] || cp -p "$TARGET" "$TARGET.orig"

cp -f "$SO" "$TARGET.new"
chmod 755 "$TARGET.new"
mv -f "$TARGET.new" "$TARGET"

echo "installed $(basename "$SO") -> $TARGET (mode=$mode)"
echo "backup: $TARGET.orig"
