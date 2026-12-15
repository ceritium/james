#!/bin/bash
# Commits and tags a release without pushing it: scripts/release.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "release: $*" >&2; exit 1; }

version=${1:-}
version=${version#v}
tag=v$version
number='(0|[1-9][0-9]*)'
[[ $version =~ ^$number\.$number\.$number(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]] ||
  die "usage: make release VERSION=0.1.0 (or 0.1.0-rc.1 for a prerelease)"

[[ $(git branch --show-current) == main ]] || die "not on main"
[[ -z $(git status --porcelain) ]] || die "the working tree has changes"
git fetch --quiet --tags origin main
[[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || die "main differs from origin/main"
! git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null || die "tag $tag already exists"
scripts/changelog.sh Unreleased >/dev/null

changelog=$(awk -v heading="## $version - $(date +%F)" '
  { print }
  $0 == "## Unreleased" { print ""; print heading }
' CHANGELOG.md)
printf '%s\n' "$changelog" >CHANGELOG.md

git commit --quiet --message "Release $version" CHANGELOG.md
git tag --annotate "$tag" --message "james $version"

cat <<MSG
Tagged $tag. Review it with:
  git show $tag
Publish it with:
  git push --atomic origin main $tag
MSG
