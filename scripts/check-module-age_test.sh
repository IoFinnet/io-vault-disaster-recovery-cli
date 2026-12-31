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
# A proxy time that is not a date.
mkdir -p "$work/srv/example.com/baddate/@v"
echo '{"Version":"v1.0.0","Time":"not-a-date"}' >"$work/srv/example.com/baddate/@v/v1.0.0.info"
# The index lists only what first appeared in the last week: "retagged" is a tag pushed a day
# ago on the 30-day-old commit.
cat >"$work/srv/index" <<JSON
{"Path":"example.com/unrelated","Version":"v9.9.9","Timestamp":"$(iso $((now - 3 * day)))"}
{"Path":"example.com/retagged","Version":"v1.1.0","Timestamp":"$(iso $((now - day)))"}
JSON

# A paged index: the page for a cursor is served from "<path>@<since>" when that file exists,
# else from "<path>". "paged" has a full first page and, at its cursor, a short second page whose
# first line is not JSON, followed by the retagged version.
page_limit=3
t1=$(iso $((now - 2 * day)))
cat >"$work/srv/paged" <<JSON
{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"$(iso $((now - 6 * day)))"}
{"Path":"example.com/b","Version":"v1.0.0","Timestamp":"$(iso $((now - 4 * day)))"}
{"Path":"example.com/c","Version":"v1.0.0","Timestamp":"$t1"}
JSON
printf '%s\n' '{"Path":"example.com/broken",' \
	"{\"Path\":\"example.com/retagged\",\"Version\":\"v1.1.0\",\"Timestamp\":\"$(iso $((now - day)))\"}" >"$work/srv/paged@$t1"
# The same pages with valid JSON: the retagged version is then found on the second page.
cp "$work/srv/paged" "$work/srv/goodpaged"
grep -v broken "$work/srv/paged@$t1" >"$work/srv/goodpaged@$t1"
# Valid JSON that is not an index record.
printf '%s\n' '{}' 'null' >"$work/srv/norecord"
cat >"$work/server.py" <<'PY'
import http.server, os, sys, urllib.parse
class H(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        u = urllib.parse.urlsplit(path)
        base = super().translate_path(u.path)
        since = urllib.parse.parse_qs(u.query).get("since", [""])[0]
        paged = base + "@" + since
        return paged if since and os.path.exists(paged) else base
    def log_message(self, *a): pass
os.chdir(sys.argv[2])
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 "$work/server.py" "$port" "$work/srv" >/dev/null 2>&1 &
server=$!
for _ in $(seq 50); do curl -fsS "http://127.0.0.1:$port/index" >/dev/null 2>&1 && break; sleep 0.1; done

: >"$work/base.sum"
run() { # expected-exit go.sum-lines [exceptions] [index-url] [env...]
	local want=$1 lines=$2 exc=${3:-} idx=${4:-http://127.0.0.1:$port/index} got=0
	mkdir -p "$work/mod" && printf '%s\n' "$lines" >"$work/mod/go.sum" && printf '%s\n' "$exc" >"$work/exceptions"
	(cd "$work/mod" && env "${@:5}" NOW_EPOCH=$now MODULE_PROXY="http://127.0.0.1:$port" MODULE_INDEX="$idx" \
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
run 1 "example.com/baddate v1.0.0 h1:x="
grep -q "not a date" "$work/out"
run 0 "example.com/retagged v1.1.0 h1:x=" "example.com/retagged v1.1.0 fixes an advisory"
run 0 "example.com/young v0.2.0 h1:x=" "example.com/young v0.2.0 fixes an advisory"
# An exception line without a reason does not count.
run 1 "example.com/retagged v1.1.0 h1:x=" "example.com/retagged v1.1.0   "
run 1 "example.com/old v1.0.0 h1:x=" "" "http://127.0.0.1:1/index"
grep -q "Could not read the module index" "$work/out"
# A listed version needs no index lookup, so it goes in while the index cannot be read.
run 0 "example.com/old v1.0.0 h1:x=" "example.com/old v1.0.0 fixes an advisory" "http://127.0.0.1:1/index"
# One slice over the whole week, pages of three lines: a malformed line on the second page fails
# the check instead of ending the scan early and passing the retagged version.
paged_env=(INDEX_PAGE_LIMIT=$page_limit INDEX_SLICE_SECS=$((7 * day)))
run 1 "example.com/retagged v1.1.0 h1:x=" "" "http://127.0.0.1:$port/paged" "${paged_env[@]}"
grep -q "not valid index JSON" "$work/out"
run 1 "example.com/old v1.0.0 h1:x=" "" "http://127.0.0.1:$port/norecord" "${paged_env[@]}"
grep -q "not valid index JSON" "$work/out"
run 1 "example.com/retagged v1.1.0 h1:x=" "" "http://127.0.0.1:$port/goodpaged" "${paged_env[@]}"
grep -q "first lists it" "$work/out"
run 0 "example.com/old v1.0.0 h1:x=" "" "http://127.0.0.1:$port/goodpaged" "${paged_env[@]}"
echo "check-module-age: all cases pass"
