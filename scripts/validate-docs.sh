#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$ROOT/docs/explanation/architecture"

fail() { echo "docs validation: $*" >&2; exit 1; }

for i in 01 02 03 04 05 06 07; do
  [ -f "$ARCH/$i-"*.md ] || fail "missing architecture page $i"
done
for i in 01 02 03 04 05 06 07; do
  [ -f "$ARCH/diagrams/$i-"*.svg ] || fail "missing diagram $i"
done
[ -f "$ROOT/docs/explanation/architecture.md" ] || fail "missing architecture index"

for f in \
  "docs/README.md" \
  "docs/tutorials/quickstart.md" \
  "docs/how-to/troubleshooting.md" \
  "docs/how-to/deploy-kubernetes.md" \
  "docs/reference/configuration.md" \
  ; do
  [ -f "$ROOT/$f" ] || fail "missing required doc $f"
done

if grep -Rni "air-gap" "$ROOT/docs" "$ROOT/README.md" >/dev/null 2>&1; then
  fail "stale 'air-gap' terminology found in docs"
fi

if command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' >/dev/null 2>&1; then
  python3 - "$ROOT" <<'PY'
import glob, sys, tomllib, os
root = sys.argv[1]
for p in sorted(glob.glob(os.path.join(root, "examples", "*.toml"))):
    with open(p, "rb") as f:
        tomllib.load(f)
PY
else
  echo "docs validation: skipping example TOML parse (python 3.11+ with tomllib not available)" >&2
fi

broken=0
while IFS= read -r -d '' f; do
  while read -r link; do
    case "$link" in
      http://*|https://*|mailto:*|\#*) continue ;;
    esac
    path="${link%%#*}"
    [ -z "$path" ] && continue
    dir="$(dirname "$f")"
    if [ ! -e "$dir/$path" ]; then
      echo "broken link in $f: $link" >&2
      broken=1
    fi
  done < <(grep -oE '\]\(([^)]+)\)' "$f" 2>/dev/null | sed 's/^\](//;s/)$//')
done < <(find "$ROOT/docs" "$ROOT/examples" "$ROOT/README.md" "$ROOT/CONTRIBUTING.md" "$ROOT/SECURITY.md" "$ROOT/CODE_OF_CONDUCT.md" -type f -name '*.md' -print0 2>/dev/null)

if [ "$broken" -ne 0 ]; then
  exit 1
fi

echo "docs validation: OK"
