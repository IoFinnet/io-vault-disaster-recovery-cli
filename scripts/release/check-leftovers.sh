#!/usr/bin/env bash
#
# check-leftovers.sh: fails if an earlier release attempt left a draft release or a tag behind.
#
# Usage:
#   GH_TOKEN=<token> scripts/release/check-leftovers.sh <owner/repo>
#
# Fails when:
#   - any draft release exists, or
#   - a v<major>.<minor>.<patch> tag is newer than the newest non-draft release and has no
#     release: the tag of an attempt that stopped before its draft release was created, or
#     whose draft was deleted but not its tag.
# Either one means a release stopped halfway. Releasing on top of it would skip or reuse a
# version, so the release job runs this before it signs or tags anything. Fails too when the
# API cannot be read. The token must be able to push, or drafts are not listed.
#
# Cleanup: a maintainer deletes the draft release, a repository admin deletes the tag (the v*
# tag ruleset restricts deletions), then re-run all jobs. See docs/release.md, "If a release
# fails halfway".
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 1 ]; then
  echo "usage: GH_TOKEN=<token> $0 <owner/repo>" >&2
  exit 2
fi
repo="$1"
cleanup='A maintainer deletes the draft release, a repository admin deletes the tag (the v* tag ruleset restricts deletions), then re-run all jobs. See docs/release.md, "If a release fails halfway".'

# One line per release: <tag><TAB><draft>.
if ! releases="$(gh api --paginate "repos/$repo/releases?per_page=100" --jq '.[] | "\(.tag_name)\t\(.draft)"' 2>&1)"; then
  echo "::error::Cannot list the releases of $repo: $releases" >&2
  exit 1
fi
if ! tags="$(gh api --paginate "repos/$repo/git/matching-refs/tags/v" --jq '.[].ref | ltrimstr("refs/tags/")' 2>&1)"; then
  echo "::error::Cannot list the v* tags of $repo: $tags" >&2
  exit 1
fi

failed=0

drafts="$(awk -F'\t' '$2 == "true" { print $1 }' <<<"$releases")"
if [ -n "$drafts" ]; then
  while IFS= read -r t; do
    echo "::error::Draft release '${t}' exists: an earlier release attempt stopped halfway. $cleanup" >&2
  done <<<"$drafts"
  failed=1
fi

semver='^v[0-9]+\.[0-9]+\.[0-9]+$'
# Sorts vX.Y.Z lines by version, oldest first.
by_version() { sed 's/^v//' | sort -t. -k1,1n -k2,2n -k3,3n | sed 's/^/v/'; }

released="$(awk -F'\t' '$2 == "false" { print $1 }' <<<"$releases" | { grep -E "$semver" || true; })"
newest="$(by_version <<<"$released" | sed '/^v$/d' | tail -n 1)"

while IFS= read -r t; do
  [ -n "$t" ] || continue
  if [ -n "$newest" ] && [ "$(printf '%s\n%s\n' "$newest" "$t" | by_version | tail -n 1)" != "$t" ]; then
    continue # not newer than the newest release
  fi
  if [ "$t" = "$newest" ]; then
    continue
  fi
  if grep -qxF "$t" <<<"$released"; then
    continue
  fi
  echo "::error::Tag $t is newer than the newest release (${newest:-none}) and has no published release: an earlier release attempt stopped halfway. $cleanup" >&2
  failed=1
done < <({ grep -E "$semver" <<<"$tags" || true; } | by_version | sed '/^v$/d')

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "No draft release and no tag newer than ${newest:-none} without a release." >&2
