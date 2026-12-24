#!/usr/bin/env bash
#
# check-version.sh: fails unless the version planned for a release is still the one to release.
#
# Usage:
#   GH_TOKEN=<token> scripts/release/check-version.sh <owner/repo> <planned version> <rechecked tag> <commit sha>
#
# <planned version> is bare (1.2.3), as the plan job wrote it. <rechecked tag> is what a new
# release-me dry run gives now (v1.2.3, or empty when it finds nothing to release).
#
# Exits 0 and prints "state=planned" when the rechecked tag is v<planned version>: the release
# can go ahead.
#
# Exits with the result of `check-release.sh ... published` and prints "state=published" when
# they differ because the release of this very commit is already published: tag v<planned
# version> points at <commit sha> and its release is not a draft. That happens when "Re-run
# failed jobs" follows a run that published the release but failed afterwards; the release
# must not be made again, only checked.
#
# Fails otherwise: a newer release was published since the plan (re-run all jobs to plan
# again), or an earlier attempt left a draft release or the tag behind.
#
# The "state=..." line is meant for $GITHUB_OUTPUT; everything else goes to stderr.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 4 ]; then
  echo "usage: GH_TOKEN=<token> $0 <owner/repo> <planned version> <rechecked tag> <commit sha>" >&2
  exit 2
fi
repo="$1"
planned="$2"
rechecked="$3"
sha="$4"

if ! [[ "$planned" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: '$planned' is not a bare semantic version" >&2
  exit 2
fi
if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: '$sha' is not a full commit SHA" >&2
  exit 2
fi
tag="v$planned"

if [ "$rechecked" = "$tag" ]; then
  echo "release-me still plans $tag." >&2
  echo "state=planned"
  exit 0
fi

# Is the planned tag already on this commit, with a published release? Only a 404 means "no".
if tagged="$(gh api "repos/$repo/git/ref/tags/$tag" --jq '.object.sha' 2>&1)"; then
  :
elif [[ "$tagged" == *"(HTTP 404)"* ]]; then
  tagged=""
else
  echo "::error::Cannot check whether tag $tag exists: $tagged" >&2
  exit 1
fi
if [ "$tagged" = "$sha" ]; then
  # This endpoint returns published releases only; a draft gives 404. Any other error must not
  # pass for "not published".
  if draft="$(gh api "repos/$repo/releases/tags/$tag" --jq '.draft' 2>&1)"; then
    :
  elif [[ "$draft" == *"(HTTP 404)"* ]]; then
    draft=""
  else
    echo "::error::Cannot read release $tag: $draft" >&2
    exit 1
  fi
  if [ "$draft" = "false" ]; then
    echo "Release $tag of $sha is already published (release-me now says '$rechecked'). Checking it instead of releasing again." >&2
    echo "state=published"
    scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    "$scripts_dir/check-release.sh" "$repo" "$planned" "$sha" published >&2
    exit 0
  fi
fi

echo "::error::The plan said $tag, release-me now says '$rechecked'. Either a newer release was published since the plan: re-run all jobs, which plans the version again. Or an earlier attempt of this release left a draft release or the tag $tag behind: delete the draft, have a repository admin delete the tag (the v* tag ruleset restricts deletions), then re-run all jobs. See docs/release.md, \"If a release fails halfway\"." >&2
exit 1
