#!/usr/bin/env bash
set -euo pipefail

if [ -z "${GAME_DIR:-}" ]; then
    for d in "$HOME/.local/share/Steam/steamapps/common/War Thunder" \
             "$HOME/.steam/steam/steamapps/common/War Thunder"; do
        [ -d "$d/linux64" ] && GAME_DIR="$d" && break
    done
fi
GAME_DIR="${GAME_DIR:-$HOME/.local/share/Steam/steamapps/common/War Thunder}"
LINUX64="$GAME_DIR/linux64"
TARGET="$LINUX64/BEClient_x64.so"
BACKUP="$TARGET.orig"

[ -f "$BACKUP" ] || { echo "no backup: $BACKUP" >&2; exit 1; }

if pgrep -x aces >/dev/null 2>&1; then
    echo "aces is running; close the game before restoring" >&2
    exit 1
fi

cp -f "$BACKUP" "$TARGET.new"
chmod 755 "$TARGET.new"
mv -f "$TARGET.new" "$TARGET"
cmp -s "$BACKUP" "$TARGET" || { echo "restore verification failed" >&2; exit 1; }

rm -f "$BACKUP" "$LINUX64"/BEClient_emu.* "$LINUX64"/BEClient_replay.bin \
      "$LINUX64"/BEClient_capture.jsonl "$LINUX64"/BEClient_probe.log
echo "restored $TARGET"
