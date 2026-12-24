#!/usr/bin/env bash
#
# check-environment.sh: fails unless a deployment environment is protected the way a release
# needs. The release workflow runs it before any job that uses the environment, because GitHub
# creates a missing environment on first use with no protection at all, and the release job
# would then run without anyone approving it.
#
# Usage:
#   GH_TOKEN=<token> scripts/release/check-environment.sh <owner/repo> <environment> <branch>
#
# Requires all of:
#   - the environment exists;
#   - a "required reviewers" rule with at least one reviewer, and "prevent self-review" on;
#   - administrators cannot bypass the rules;
#   - deployments limited to selected branches and tags, and the only one listed is <branch>.
#
# The token needs read access to the repository (on a public repository the workflow's
# GITHUB_TOKEN with actions: read is enough).
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: GH_TOKEN=<token> $0 <owner/repo> <environment> <branch>" >&2
  exit 2
fi
repo="$1"
env_name="$2"
branch="$3"

fail() {
  echo "::error::Environment '$env_name': $1"
  failed=1
}

if ! env_json="$(gh api "repos/$repo/environments/$env_name" 2>&1)"; then
  if [[ "$env_json" == *"(HTTP 404)"* ]]; then
    echo "::error::Environment '$env_name' does not exist. Create it with its protection rules before releasing (docs/release.md, \"Settings a repository admin keeps\")."
  else
    echo "::error::Cannot read environment '$env_name': $env_json"
  fi
  exit 1
fi

failed=0

reviewers="$(jq '[.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]?] | length' <<<"$env_json")"
if [ "$reviewers" -lt 1 ]; then
  fail "no required reviewers."
fi

self_review="$(jq '[.protection_rules[]? | select(.type == "required_reviewers") | .prevent_self_review] | any(. == true)' <<<"$env_json")"
if [ "$self_review" != "true" ]; then
  fail "\"prevent self-review\" is off: whoever started the run could approve it."
fi

admins_bypass="$(jq '.can_admins_bypass' <<<"$env_json")"
if [ "$admins_bypass" != "false" ]; then
  fail "administrators can bypass the protection rules (can_admins_bypass: $admins_bypass)."
fi

custom="$(jq '.deployment_branch_policy.custom_branch_policies // false' <<<"$env_json")"
if [ "$custom" != "true" ]; then
  fail "deployments are not limited to selected branches (deployment branch policy: $(jq -c '.deployment_branch_policy' <<<"$env_json"))."
else
  if ! policies="$(gh api --paginate "repos/$repo/environments/$env_name/deployment-branch-policies" \
    --jq '.branch_policies[] | [(.type // "branch"), .name] | @tsv' 2>&1)"; then
    echo "::error::Cannot read the deployment branch policies of '$env_name': $policies"
    exit 1
  fi
  if [ "$policies" != "branch"$'\t'"$branch" ]; then
    fail "the deployment branch policies must list only branch '$branch'; found: $(tr '\t\n' ': ' <<<"$policies")"
  fi
fi

if [ "$failed" -ne 0 ]; then
  echo "The release is blocked until a repository admin fixes the environment (docs/release.md, \"Settings a repository admin keeps\")."
  exit 1
fi
echo "Environment '$env_name': $reviewers required reviewer(s), self-review prevented, no admin bypass, deployments from '$branch' only."
