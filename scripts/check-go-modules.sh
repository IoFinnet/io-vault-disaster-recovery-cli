#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Checks the Go module setup of the repository against docs/dependencies-go.md:
#   0. no go.work, go.work.sum or vendor directory, which would make the go command build
#      from something other than go.mod, go.sum and the checksum database;
#   1. every module in go.mod (require and replace targets) has a row in the module tables,
#      and every row names a module that is still in go.mod and has a Linked value and a reason;
#   2. the "Linked" column of each row matches what go version -m reports for a linux/amd64
#      and a windows/amd64 build: "yes" is in the Linux binary, "Windows" only in the Windows
#      one, "no" in neither;
#   3. the tss-lib pin recorded there matches go.mod and go.sum, and the pinned version,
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

# 0. Workspace and vendor files. A go.work file (here or in a parent directory) can replace any
# module with a local copy, and a vendor directory is built from instead of the module cache.
# Neither is checked against go.sum. Look both at what git tracks and at the working tree, so
# an ignored file is caught too.
for f in go.work go.work.sum vendor; do
	if [[ -n $(git ls-files -- "$f") || -e $f ]]; then
		fail "$f must not exist in this repository: the build must come from go.mod and go.sum alone"
	fi
done
if [[ $(GOWORK='' go env GOWORK) != "" ]]; then
	fail "the go command finds a workspace file at $(GOWORK='' go env GOWORK). Remove it, or build with GOWORK=off."
fi

# 1. Module rows. A row starts with "| `module` |".
gomod_modules=$(go mod edit -json | jq -r '(.Require // [])[].Path, (.Replace // [])[].New.Path' | sort -u)
# The backticks below are literal Markdown, not command substitution.
# shellcheck disable=SC2016
doc_modules=$(grep -oE '^\| `[^`]+` \|' "$doc" | sed -E 's/^\| `([^`]+)` \|$/\1/' | sort -u)

while IFS= read -r m; do
	[[ -n $m ]] || continue
	grep -qxF -- "$m" <<<"$doc_modules" || fail "$m is in go.mod but has no row in $doc. Add one that says why it is needed."
done <<<"$gomod_modules"

while IFS= read -r m; do
	[[ -n $m ]] || continue
	grep -qxF -- "$m" <<<"$gomod_modules" || fail "$doc has a row for $m, which is no longer in go.mod. Remove the row."
done <<<"$doc_modules"

# 2. The "Linked" column. go version -m lists the modules compiled into a binary as "dep" lines,
# followed by a "=>" line when the module is replaced; both paths count as linked.
bin=$(mktemp -d)
linked() {
	CGO_ENABLED=0 GOOS=$1 GOARCH=amd64 GOWORK=off go build -mod=readonly -trimpath -o "$bin/$1" . &&
		go version -m "$bin/$1" | awk '$1 == "dep" || $1 == "=>" { print $2 }' | sort -u
}
linux_deps=$(linked linux) || { rm -rf "$bin"; fail "could not build for linux/amd64"; exit "$status"; }
windows_deps=$(linked windows) || { rm -rf "$bin"; fail "could not build for windows/amd64"; exit "$status"; }
rm -rf "$bin"

# Every module row, the same rows as in step 1, as "module|Linked|Why|complete". A row is complete
# with exactly the three cells; one without a Linked or Why value fails instead of being skipped.
# shellcheck disable=SC2016 # the awk pattern below has literal Markdown backticks
while IFS='|' read -r m col why complete; do
	[[ -n $m ]] || continue
	if [[ $complete != 1 || -z $col || -z $why ]]; then
		fail "$doc: the row for $m must have a Linked value and a reason, and no other cells"
		continue
	fi
	in_linux=no in_windows=no
	grep -qxF -- "$m" <<<"$linux_deps" && in_linux=yes
	grep -qxF -- "$m" <<<"$windows_deps" && in_windows=yes
	case "$col" in
	yes) [[ $in_linux == yes ]] || fail "$doc says $m is linked, but it is not in a linux/amd64 build" ;;
	Windows) [[ $in_windows == yes && $in_linux == no ]] || fail "$doc says $m is linked on Windows only, but linux/amd64: $in_linux, windows/amd64: $in_windows" ;;
	no) [[ $in_linux == no && $in_windows == no ]] || fail "$doc says $m is not linked, but linux/amd64: $in_linux, windows/amd64: $in_windows" ;;
	*) fail "$doc: the Linked column for $m is '$col', expected yes, no or Windows" ;;
	esac
done < <(awk -F'|' '/^[|] `[^`]+` [|]/ {
	for (i = 2; i <= NF; i++) gsub(/^ +| +$/, "", $i)
	m = $2; gsub(/`/, "", m)
	print m "|" $3 "|" $4 "|" (NF == 5 && $5 == "")
}' "$doc")

while IFS= read -r m; do
	[[ -n $m ]] || continue
	grep -qxF -- "$m" <<<"$doc_modules" || fail "$m is compiled into the linux/amd64 binary but has no row in $doc"
done <<<"$linux_deps"

# 3. tss-lib pin. Rows of the pin table look like "| Commit | `<value>` |".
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

have_module="" have_version=""
# The replacement the build actually selects for the required version, not the first replace
# line naming the module: a version-specific replace may apply instead.
read -r have_module have_version < <(GOWORK=off go list -mod=readonly -m \
	-f '{{with .Replace}}{{.Path}} {{.Version}}{{end}}' "$tss_require") || true
if [[ -z $have_module ]]; then
	fail "go.mod has no replace for $tss_require. The pin in $doc expects one; update both together."
	exit "$status"
fi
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
