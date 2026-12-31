#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Refuses module versions that are new to go.sum and appeared less than MIN_AGE_DAYS ago, so a
# hand-made update gets the same wait as a Dependabot one (docs/dependencies-go.md).
#
# Usage: scripts/check-module-age.sh <go.sum of the base branch>
# Run from the repository root. Needs bash 4.3 or later (wait -n), GNU date and sed, curl and jq.
#
# Which date counts. The module proxy's .info Time is the commit time for a module fetched from
# git, so a tag pushed today on an old commit looks old there. What counts is when the version
# first appeared, which the module index (index.golang.org) records:
#   1. a version whose proxy Time is less than MIN_AGE_DAYS old is too new, with no more lookups;
#   2. for the others, the index of the last MIN_AGE_DAYS is read once: a version listed there
#      first appeared within that window and is too new.
# If the proxy or the index cannot be read, the check fails: it never passes on a date it could
# not verify. A version that must go in sooner, such as a security fix, is listed with its
# reason in .github/go-module-age-exceptions, so the exception is reviewed in the same pull
# request.
set -euo pipefail

base_sum=${1:?usage: $0 <go.sum of the base branch>}
min_days=${MIN_AGE_DAYS:-7}
exceptions=${AGE_EXCEPTIONS:-.github/go-module-age-exceptions}
proxy=${MODULE_PROXY:-https://proxy.golang.org}
index=${MODULE_INDEX:-https://index.golang.org/index}
page_limit=${INDEX_PAGE_LIMIT:-2000}
now=${NOW_EPOCH:-$(date -u +%s)}
cutoff=$((now - min_days * 86400))
status=0

for f in "$base_sum" go.sum; do
	[[ -f $f ]] || { echo "::error::$f not found (run from the repository root)"; exit 1; }
done

# The module proxy wants upper-case letters as "!" plus the lower-case letter.
escape() { sed -E 's/([A-Z])/!\L\1/g' <<<"$1"; }

# A line counts only with a reason after the version.
excepted() { # module version
	[[ -f $exceptions ]] && awk -v m="$1" -v v="$2" '$1 == m && $2 == v && NF > 2 { found = 1 } END { exit !found }' "$exceptions"
}

too_new() { # module version reason
	if excepted "$1" "$2"; then
		echo "allowed $1 $2 ($3; listed in $exceptions)"
	else
		echo "::error::$1 $2: $3. Wait until it is $min_days days old, or list it in $exceptions with the reason."
		status=1
	fi
}

# "module version" for every module version in go.sum that the base branch's go.sum lacks.
new_versions=$(comm -13 \
	<(awk '{ sub("/go.mod$", "", $2); print $1, $2 }' "$base_sum" | sort -u) \
	<(awk '{ sub("/go.mod$", "", $2); print $1, $2 }' go.sum | sort -u))

if [[ -z $new_versions ]]; then
	echo "No module version is new to go.sum."
	exit 0
fi

# 1. Proxy time. Anything newer than the cutoff is too new already.
to_check=""
while read -r mod ver; do
	info=$(curl -fsS --max-time 30 "$proxy/$(escape "$mod")/@v/$(escape "$ver").info") || {
		echo "::error::Could not read $mod $ver from $proxy."
		status=1
		continue
	}
	published=$(jq -r '.Time // empty' <<<"$info")
	if [[ -z $published ]]; then
		echo "::error::$proxy gave no time for $mod $ver."
		status=1
		continue
	fi
	published_s=$(date -u -d "$published" +%s 2>/dev/null) || {
		echo "::error::$proxy gave a time for $mod $ver that is not a date: $published"
		status=1
		continue
	}
	if ((published_s > cutoff)); then
		too_new "$mod" "$ver" "its proxy time is $published"
	elif excepted "$mod" "$ver"; then
		# Listed and reviewed already, so the index is not read for it, and an index outage does
		# not block it.
		echo "allowed $mod $ver (listed in $exceptions; its first appearance was not looked up)"
	else
		to_check+="$mod $ver"$'\n'
	fi
done <<<"$new_versions"

[[ -n $to_check ]] || exit "$status"

# 2. First appearance. Read the index from the cutoff to now and collect the versions listed in
# it, so a new tag on an older commit is caught.
window_start=$(date -u -d "@$cutoff" +%Y-%m-%dT%H:%M:%SZ)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s' "$to_check" | awk 'NF == 2 { print "\"" $1 "\" \"" $2 "\"" }' >"$tmp/wanted"

# The window holds a few hundred pages and the index pages by time, so it is read in time
# slices, several at once. Each slice keeps only the lines for the versions being checked.
slice_secs=${INDEX_SLICE_SECS:-21600}
parallel=${INDEX_PARALLEL:-4}
scan_slice() { # start end
	local since last last_s lines rc n=0
	since=$(date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ)
	while :; do
		if ! curl -fsS --max-time 60 --retry 6 --retry-max-time 180 -o "$tmp/page.$1" "$index?since=$since&limit=$page_limit"; then
			echo "$since" >"$tmp/failed.$1"
			return
		fi
		n=$((n + 1))
		# A page with a line that is not an index record (JSON with a non-empty Path, Version and
		# Timestamp) fails the slice: skipping it could skip the version.
		if ! jq -r 'if ([.Path, .Version, .Timestamp] | all(type == "string" and . != ""))
			then "\"\(.Path)\" \"\(.Version)\" \(.Timestamp)" else error("not an index record") end' \
			"$tmp/page.$1" >"$tmp/parsed.$1" 2>/dev/null; then
			echo "$since (a page that is not valid index JSON)" >"$tmp/failed.$1"
			return
		fi
		# grep exits 1 when nothing matches, which is fine; anything above 1 is an error.
		rc=0
		grep -F -f "$tmp/wanted" "$tmp/parsed.$1" >>"$tmp/found.$1" || rc=$?
		if ((rc > 1)); then
			echo "$since (could not filter a page)" >"$tmp/failed.$1"
			return
		fi
		lines=$(grep -c . "$tmp/parsed.$1" || true)
		if ((lines > 0)); then
			last=$(tail -n 1 "$tmp/parsed.$1" | awk '{ print $NF }')
			last_s=$(date -u -d "$last" +%s 2>/dev/null) || {
				echo "$since (a timestamp that is not a date)" >"$tmp/failed.$1"
				return
			}
			((last_s >= $2)) && break
		fi
		if ((lines < page_limit)); then
			# The index has no more entries. Only the newest slice can reach its end; before that the
			# index goes on past the slice, so a short page there leaves part of the slice unread.
			(($2 >= now)) && break
			echo "$since (a short page before the end of the time slice)" >"$tmp/failed.$1"
			return
		fi
		if [[ $last == "$since" ]]; then
			echo "$since (a full page with one timestamp)" >"$tmp/failed.$1"
			return
		fi
		since=$last
	done
	echo "$n" >"$tmp/pages.$1"
}
for ((t = cutoff; t < now; t += slice_secs)); do
	while (($(jobs -rp | wc -l) >= parallel)); do wait -n || true; done
	scan_slice "$t" "$((t + slice_secs < now ? t + slice_secs : now))" &
done
wait
# Every slice must end with a page count or a recorded failure; a worker that stopped any other way
# (set -e on an unexpected error) leaves neither, and its slice was not fully read.
for ((t = cutoff; t < now; t += slice_secs)); do
	if [[ ! -f $tmp/pages.$t && ! -f $tmp/failed.$t ]]; then
		echo "$(date -u -d "@$t" +%Y-%m-%dT%H:%M:%SZ) (the scan of this part stopped early)" >"$tmp/failed.$t"
	fi
done
if compgen -G "$tmp/failed.*" >/dev/null; then
	echo "::error::Could not read the module index ($index) since $(head -n 1 "$(compgen -G "$tmp/failed.*" | head -n 1)"), so the first appearance of a new version cannot be checked. Retry, or list the versions in $exceptions with the reason."
	exit 1
fi
cat "$tmp"/found.* >"$tmp/found" 2>/dev/null || : >"$tmp/found"
pages=$(cat "$tmp"/pages.* 2>/dev/null | awk '{ s += $1 } END { print s + 0 }')

while read -r mod ver; do
	[[ -n $mod ]] || continue
	first=$(awk -v k="\"$mod\" \"$ver\"" 'index($0, k " ") == 1 { print $3 }' "$tmp/found" | sort | head -n 1)
	if [[ -n $first ]]; then
		too_new "$mod" "$ver" "the module index first lists it at $first"
	else
		echo "ok      $mod $ver (first listed before $window_start)"
	fi
done <<<"$to_check"
echo "Read $pages page(s) of the module index."

exit "$status"
