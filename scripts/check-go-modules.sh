#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Checks that docs/dependencies-go.md matches go.mod:
#   1. every module in go.mod (require and replace targets) has a row in the module tables,
#      and every row names a module that is still in go.mod;
#   2. the tss-lib pin recorded there matches go.mod and go.sum, and the pinned version,
#      downloaded straight from its git repository, is the recorded commit with the recorded
#      hash.
# Run from the repository root. Needs go, jq and git. Used by .github/workflows/go-modules.yml.

set -euo pipefail

doc=docs/dependencies-go.md
tss_require=github.com/iofinnet/tss-lib/v3
status=0

fail() {
	# GitHub Actions shows ::error lines as annotations; elsewhere they are plain text.
	echo "::error::$*"
	status=1
}

[[ -f $doc ]] || { echo "::error::$doc not found (run from the repository root)"; exit 1; }

# 1. Module rows. A row starts with "| `module` |".
gomod_modules=$(go mod edit -json | jq -r '(.Require // [])[].Path, (.Replace // [])[].New.Path' | sort -u)
doc_modules=$(grep -oE '^\| `[^`]+` \|' "$doc" | sed -E 's/^\| `([^`]+)` \|$/\1/' | sort -u)

while IFS= read -r m; do
	[[ -n $m ]] || continue
	grep -qxF -- "$m" <<<"$doc_modules" || fail "$m is in go.mod but has no row in $doc. Add one that says why it is needed."
done <<<"$gomod_modules"

while IFS= read -r m; do
	[[ -n $m ]] || continue
	grep -qxF -- "$m" <<<"$gomod_modules" || fail "$doc has a row for $m, which is no longer in go.mod. Remove the row."
done <<<"$doc_modules"

# 2. tss-lib pin. Rows of the pin table look like "| Commit | `<value>` |".
pin_field() {
	sed -nE "s/^\| $1 \| \`([^\`]+)\` \|$/\1/p" "$doc" | head -n 1
}
want_module=$(pin_field Module)
want_version=$(pin_field Version)
want_commit=$(pin_field Commit)
want_sum=$(pin_field go.sum)
if [[ -z $want_module || -z $want_version || -z $want_commit || -z $want_sum ]]; then
	fail "the tss-lib pin table in $doc is missing Module, Version, Commit or go.sum"
	exit "$status"
fi

read -r have_module have_version < <(go mod edit -json |
	jq -r --arg p "$tss_require" '(.Replace // [])[] | select(.Old.Path == $p) | "\(.New.Path) \(.New.Version // "")"')
if [[ "$have_module $have_version" != "$want_module $want_version" ]]; then
	fail "go.mod replaces $tss_require with '$have_module $have_version', $doc records '$want_module $want_version'. Update the pin table."
fi
if [[ $want_version != *"-${want_commit:0:12}" ]]; then
	fail "the recorded version $want_version does not end in the recorded commit ${want_commit:0:12}"
fi
if ! grep -qxF "$want_module $want_version $want_sum" go.sum; then
	fail "go.sum does not have '$want_module $want_version $want_sum'"
fi

# Download from git, not the module proxy, into an empty cache, outside this module so go.mod
# and go.sum are not consulted. Go then reports the commit it resolved (Origin.Hash) and the
# hash of the module tree it built from that commit, still checked against sum.golang.org.
work=$(mktemp -d)
trap 'GOMODCACHE="$work/cache" go clean -modcache >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/empty"
info=$(cd "$work/empty" && GOMODCACHE="$work/cache" GOPROXY=direct GOFLAGS=-mod=mod GOWORK=off \
	go mod download -json "$want_module@$want_version") || {
	echo "$info"
	fail "could not download $want_module@$want_version from its git repository"
	exit "$status"
}
have_commit=$(jq -r '.Origin.Hash // empty' <<<"$info")
have_sum=$(jq -r '.Sum // empty' <<<"$info")
[[ $have_commit == "$want_commit" ]] || fail "$want_module@$want_version resolves to commit '$have_commit', $doc records $want_commit"
[[ $have_sum == "$want_sum" ]] || fail "$want_module@$want_version from git hashes to '$have_sum', $doc and go.sum record $want_sum"

if [[ $status -eq 0 ]]; then
	echo "$(wc -l <<<"$gomod_modules" | tr -d ' ') modules in go.mod, all documented in $doc."
	echo "tss-lib: $want_module@$want_version is commit $want_commit ($want_sum)."
fi
exit "$status"
