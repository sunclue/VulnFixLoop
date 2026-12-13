#!/usr/bin/env bash
# Copy the critical experiment assets from the E: USB data disk to the D: SSD.
# Run this immediately after the E: disk reconnects, before any new experiment.
#
#   bash scripts/backup-data-disk-wsl.sh [BACKUP_ROOT]
set -uo pipefail
SRC=/mnt/e/VulnFixLoop
STAMP=$(date +%Y%m%d-%H%M%S)
DEST=${1:-/mnt/d/VulnFixLoopData/backup-$STAMP}

fail() { echo "ERROR: $*" >&2; exit 1; }
echo "== source check =="
test -d "$SRC/data" || fail "E: data disk not mounted (/mnt/e/VulnFixLoop/data missing) — reconnect the disk first"
echo "source: $SRC"
du -sh "$SRC/data" "$SRC/logs" 2>/dev/null || true

echo "== copy critical assets to $DEST =="
mkdir -p "$DEST"
for rel in data/public data/private data/logs; do
  src="$SRC/$rel"
  test -e "$src" || { echo "skip missing $rel"; continue; }
  dest="$DEST/$rel"
  mkdir -p "$dest"
  echo "--- rsync $rel"
  if command -v rsync >/dev/null; then
    rsync -a --info=progress2 "$src/" "$dest/" || fail "rsync failed for $rel"
  else
    cp -a "$src/." "$dest/" || fail "cp failed for $rel"
  fi
done

echo "== verify copy sizes =="
du -sh "$SRC/data" "$DEST/data" 2>/dev/null || true
find "$DEST" -type f | wc -l
echo "backup_dir=$DEST"
echo "DONE $(date -Is)"
