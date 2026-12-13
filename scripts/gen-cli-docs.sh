#!/usr/bin/env bash
set -euo pipefail

# Generate docs/reference/cli.md from each binary's --help output.
# Requires the binaries to be built first (run in the `test` CI job or locally).

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/docs/reference/cli.md"

bins=(opentun-edge opentun-origin opentun-client opentun-control opentun-k8s)

{
  echo "# CLI reference"
  echo
  echo "Auto-generated from \`--help\`. Canonical long flags are shown; many aliases exist."
  echo
  for b in "${bins[@]}"; do
    if command -v "$b" >/dev/null 2>&1; then
      cmd="$b"
    elif [ -x "$ROOT/target/debug/$b" ]; then
      cmd="$ROOT/target/debug/$b"
    elif [ -x "$ROOT/target/release/$b" ]; then
      cmd="$ROOT/target/release/$b"
    else
      echo "warning: $b not found; skipping" >&2
      continue
    fi
    echo "## $b"
    echo
    echo '```text'
    "$cmd" --help
    echo '```'
    echo
  done
} > "$OUT"

echo "wrote $OUT"
