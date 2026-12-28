#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Refuses module versions that are new to go.sum and were published less than MIN_AGE_DAYS ago,
# so a hand-made update gets the same wait as a Dependabot one (docs/dependencies-go.md).
#
# Usage: scripts/check-module-age.sh <go.sum of the base branch>
#
# The publication time comes from the module proxy (proxy.golang.org/<module>/@v/<version>.info).
# A version that must go in sooner, such as a security fix, is listed with its reason in
# .github/go-module-age-exceptions, so the exception is reviewed in the same pull request.
set -euo pipefail

base_sum=${1:?usage: $0 <go.sum of the base branch>}
min_days=${MIN_AGE_DAYS:-7}
exceptions=.github/go-module-age-exceptions
proxy=${MODULE_PROXY:-https://proxy.golang.org}
now=${NOW_EPOCH:-$(date -u +%s)}
status=0

# The module proxy wants upper-case letters as "!" plus the lower-case letter.
escape() { sed -E 's/([A-Z])/!\L\1/g' <<<"$1"; }

excepted() {
	[[ -f $exceptions ]] && grep -qE "^$(sed 's/[.[\*^$/]/\\&/g' <<<"$1")[[:space:]]+$(sed 's/[.[\*^$/+]/\\&/g' <<<"$2")([[:space:]]|$)" "$exceptions"
}

# "module version" for every module version in go.sum that the base branch's go.sum lacks.
new_versions=$(comm -13 \
	<(awk '{ sub("/go.mod$", "", $2); print $1, $2 }' "$base_sum" | sort -u) \
	<(awk '{ sub("/go.mod$", "", $2); print $1, $2 }' go.sum | sort -u))

if [[ -z $new_versions ]]; then
	echo "No module version is new to go.sum."
	exit 0
fi

while read -r mod ver; do
	info=$(curl -fsS --max-time 30 "$proxy/$(escape "$mod")/@v/$(escape "$ver").info") || {
		echo "::error::Could not read the publication time of $mod $ver from $proxy."
		status=1
		continue
	}
	published=$(jq -r '.Time // empty' <<<"$info")
	if [[ -z $published ]]; then
		echo "::error::$proxy gave no publication time for $mod $ver."
		status=1
		continue
	fi
	age_days=$(((now - $(date -u -d "$published" +%s)) / 86400))
	if ((age_days >= min_days)); then
		echo "ok      $mod $ver (published $published, $age_days days ago)"
	elif excepted "$mod" "$ver"; then
		echo "allowed $mod $ver (published $published, $age_days days ago; listed in $exceptions)"
	else
		echo "::error::$mod $ver was published $age_days days ago ($published). Wait until it is $min_days days old, or list it in $exceptions with the reason."
		status=1
	fi
done <<<"$new_versions"

exit "$status"
