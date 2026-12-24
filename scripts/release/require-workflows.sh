#!/usr/bin/env bash
#
# require-workflows.sh: waits until the given workflows have passed on a commit, and fails if any
# of them failed, was cancelled or did not finish in time.
#
# Usage:
#   GH_TOKEN=<token> scripts/release/require-workflows.sh <owner/repo> <commit sha> <workflow file>...
#
# A workflow file is the path of a workflow in the repository, such as
# .github/workflows/test.yml. A path with a leading "?" is required only if that file exists at
# the commit (for a check another pull request adds); the API must answer 404 for it to be
# skipped, any other error fails. Only runs started by a push to the commit
# count, and only the latest run of each. Matching runs by workflow file and not by check
# name means another workflow or app cannot satisfy the requirement by reusing a check name.
#
# Environment:
#   TIMEOUT_SECONDS   how long to wait in total (default 3600)
#   POLL_SECONDS      how long to wait between polls (default 30)
#
# The token needs actions: read and contents: read on the repository.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: GH_TOKEN=<token> $0 <owner/repo> <commit sha> <workflow file>..." >&2
  exit 2
fi
repo="$1"
sha="$2"
shift 2

if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: '$sha' is not a full commit SHA" >&2
  exit 2
fi

timeout="${TIMEOUT_SECONDS:-3600}"
poll="${POLL_SECONDS:-30}"

required=()
for path in "$@"; do
  if [[ "$path" == \?* ]]; then
    path="${path#\?}"
    # Only a 404 means the file is not there. Any other error (token, rate limit, outage)
    # fails, so an API problem cannot drop a required workflow.
    if ! err="$(gh api "repos/$repo/contents/$path?ref=$sha" --silent 2>&1)"; then
      if [[ "$err" == *"(HTTP 404)"* ]]; then
        echo "$path does not exist at $sha: not required."
        continue
      fi
      echo "error: cannot check whether $path exists at $sha: $err" >&2
      exit 1
    fi
  fi
  required+=("$path")
done

if [ "${#required[@]}" -eq 0 ]; then
  echo "error: no workflow to require" >&2
  exit 2
fi

deadline=$(($(date +%s) + timeout))
while :; do
  # Every push run on the commit, one per line: path, creation time, attempt, status and
  # conclusion. A re-run keeps its run and reports its latest attempt.
  runs="$(gh api --paginate "repos/$repo/actions/runs?head_sha=$sha&event=push&per_page=100" \
    --jq '.workflow_runs[] | [.path, .created_at, (.run_attempt | tostring), .status, (.conclusion // "")] | @tsv')"

  pending=0
  failed=0
  for path in "${required[@]}"; do
    # The most recent run of this workflow file.
    latest="$(awk -F'\t' -v p="$path" '$1 == p' <<<"$runs" | LC_ALL=C sort -t$'\t' -k2,2 | tail -n 1)"
    if [ -z "$latest" ]; then
      echo "  $path: no run yet"
      pending=1
      continue
    fi
    IFS=$'\t' read -r _ _ attempt status conclusion <<<"$latest"
    if [ "$status" != "completed" ]; then
      echo "  $path: $status (attempt $attempt)"
      pending=1
    elif [ "$conclusion" = "success" ]; then
      echo "  $path: success (attempt $attempt)"
    else
      echo "::error::$path finished with '$conclusion' on $sha (attempt $attempt)."
      failed=1
    fi
  done

  if [ "$failed" -ne 0 ]; then
    exit 1
  fi
  if [ "$pending" -eq 0 ]; then
    echo "Every required workflow passed on $sha."
    exit 0
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "::error::Timed out after ${timeout}s waiting for the required workflows on $sha."
    exit 1
  fi
  echo "Waiting ${poll}s..."
  sleep "$poll"
done
