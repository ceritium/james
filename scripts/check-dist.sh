#!/bin/bash
# Checks the binary inside a release archive: scripts/check-dist.sh ARCHIVE VERSION
set -euo pipefail

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
tar -xzf "$1" -C "$dir"

die() { echo "$1: $2" >&2; exit 1; }

codesign --verify --strict "$dir/james"
signature=$(codesign -d --verbose=2 --entitlements - "$dir/james" 2>&1)
[[ $signature == *flags=*runtime* ]] || die "$1" "not signed with the hardened runtime"
[[ $signature == *disable-library-validation* ]] || die "$1" "entitlements are missing"

version=$("$dir/james" version)
[[ $version == "$2" ]] || die "$1" "james version is $version, want $2"
