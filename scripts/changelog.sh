#!/bin/bash
# Prints the CHANGELOG.md notes for a version, or for "Unreleased".
set -euo pipefail
cd "$(dirname "$0")/.."

notes=$(awk -v version="$1" '
  /^## / { if (found) exit; found = ($2 == version); next }
  found && (NF || started) { started = 1; print }
' CHANGELOG.md)

if ! grep -q '^[^#]' <<<"$notes"; then
  echo "CHANGELOG.md has no notes for $1" >&2
  exit 1
fi
printf '%s\n' "$notes"
