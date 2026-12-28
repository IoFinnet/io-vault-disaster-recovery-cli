#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Tests scripts/check-module-age.sh against a local stand-in for the module proxy and index.
# Needs python3, curl and jq. Run from the repository root.
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/check-module-age.sh
work=$(mktemp -d)
trap 'kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT

now=$(date -u -d 2026-06-15T12:00:00Z +%s)
day=86400
iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }

# Proxy times: "old" is a commit from 30 days ago; "young" one from 2 days ago.
mkdir -p "$work/srv/example.com/old/@v" "$work/srv/example.com/retagged/@v" "$work/srv/example.com/young/@v"
echo "{\"Version\":\"v1.0.0\",\"Time\":\"$(iso $((now - 30 * day)))\"}" >"$work/srv/example.com/old/@v/v1.0.0.info"
echo "{\"Version\":\"v1.1.0\",\"Time\":\"$(iso $((now - 30 * day)))\"}" >"$work/srv/example.com/retagged/@v/v1.1.0.info"
echo "{\"Version\":\"v0.2.0\",\"Time\":\"$(iso $((now - 2 * day)))\"}" >"$work/srv/example.com/young/@v/v0.2.0.info"
# The index lists only what first appeared in the last week: "retagged" is a tag pushed a day
# ago on the 30-day-old commit.
cat >"$work/srv/index" <<JSON
{"Path":"example.com/unrelated","Version":"v9.9.9","Timestamp":"$(iso $((now - 3 * day)))"}
{"Path":"example.com/retagged","Version":"v1.1.0","Timestamp":"$(iso $((now - day)))"}
JSON

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
(cd "$work/srv" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) &
server=$!
for _ in $(seq 50); do curl -fsS "http://127.0.0.1:$port/index" >/dev/null 2>&1 && break; sleep 0.1; done

: >"$work/base.sum"
run() { # expected-exit go.sum-lines [exceptions] [index-url]
	local want=$1 lines=$2 exc=${3:-} idx=${4:-http://127.0.0.1:$port/index} got=0
	mkdir -p "$work/mod" && printf '%s\n' "$lines" >"$work/mod/go.sum" && printf '%s\n' "$exc" >"$work/exceptions"
	(cd "$work/mod" && NOW_EPOCH=$now MODULE_PROXY="http://127.0.0.1:$port" MODULE_INDEX="$idx" \
		AGE_EXCEPTIONS="$work/exceptions" bash "$script" "$work/base.sum") >"$work/out" 2>&1 || got=$?
	if [[ $got != "$want" ]]; then
		echo "FAIL: want exit $want, got $got for: $lines"
		cat "$work/out"
		exit 1
	fi
}

run 0 "example.com/old v1.0.0 h1:x="
run 1 "example.com/retagged v1.1.0 h1:x="
grep -q "first lists it" "$work/out"
run 1 "example.com/young v0.2.0 h1:x="
grep -q "proxy time" "$work/out"
run 0 "example.com/retagged v1.1.0 h1:x=" "example.com/retagged v1.1.0 fixes an advisory"
run 1 "example.com/old v1.0.0 h1:x=" "" "http://127.0.0.1:1/index"
grep -q "Could not read the module index" "$work/out"
echo "check-module-age: all cases pass"
