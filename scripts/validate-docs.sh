#!/usr/bin/env bash
set -euo pipefail

# Validate that the architecture book (mirroring board.jam) is complete and
# internally consistent. Intended for CI and local checks.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$ROOT/docs/architecture"

fail() { echo "board validation: $*" >&2; exit 1; }

# Required architecture pages and diagrams.
for i in 01 02 03 04 05 06 07; do
  [ -f "$ARCH/$i-"*.md ] || fail "missing architecture page $i"
done
for i in 01 02 03 04 05 06 07; do
  [ -f "$ARCH/diagrams/$i-"*.svg ] || fail "missing diagram $i"
done
[ -f "$ROOT/docs/architecture.md" ] || fail "missing architecture index"

# No stale terminology.
if grep -Rni "air-gap" "$ROOT/docs" "$ROOT/README.md" >/dev/null 2>&1; then
  fail "stale 'air-gap' terminology found in docs"
fi

# Every markdown link to a local file must resolve.
broken=0
while IFS= read -r -d '' f; do
  # Extract relative markdown links [text](path) excluding http(s) and anchors.
  while read -r link; do
    case "$link" in
      http://*|https://*|mailto:*|\#*) continue ;;
    esac
    # strip anchor
    path="${link%%#*}"
    [ -z "$path" ] && continue
    dir="$(dirname "$f")"
    if [ ! -e "$dir/$path" ]; then
      echo "broken link in $f: $link" >&2
      broken=1
    fi
  done < <(grep -oE '\]\(([^)]+)\)' "$f" 2>/dev/null | sed 's/^\](//;s/)$//')
done < <(find "$ROOT/docs" "$ROOT/README.md" -type f -name '*.md' -print0)

if [ "$broken" -ne 0 ]; then
  exit 1
fi

echo "board validation: OK"