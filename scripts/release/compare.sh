#!/usr/bin/env bash
#
# compare.sh: fails unless two directories hold the same files, byte for byte.
#
# Usage:
#   scripts/release/compare.sh <dir A> <dir B>
#
# CI runs it on the binaries of two independent builds of the same commit, and again on the
# release files packaged from each, so a release is published only when the build reproduces.
# Only regular files at the top level are compared; subdirectories are ignored.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <dir A> <dir B>" >&2
  exit 2
fi
a="$1"
b="$2"

list() { (cd "$1" && find . -maxdepth 1 -type f | sed 's|^\./||' | sort); }

names_a="$(list "$a")"
names_b="$(list "$b")"
if [ -z "$names_a" ]; then
  echo "error: $a holds no files" >&2
  exit 1
fi

status=0
if [ "$names_a" != "$names_b" ]; then
  echo "::error::The two builds produced different file lists."
  diff <(echo "$names_a") <(echo "$names_b") || true
  status=1
fi

printf '%-12s %-64s %s\n' "result" "sha256" "file"
while IFS= read -r name; do
  [ -f "$b/$name" ] || continue
  sum_a="$(sha256sum "$a/$name" | cut -d' ' -f1)"
  sum_b="$(sha256sum "$b/$name" | cut -d' ' -f1)"
  if [ "$sum_a" = "$sum_b" ]; then
    printf '%-12s %-64s %s\n' "identical" "$sum_a" "$name"
  else
    printf '%-12s %-64s %s\n' "DIFFERENT" "$sum_a" "$name"
    printf '%-12s %-64s %s\n' "" "$sum_b" "(second build)"
    echo "::error file=$name::$name differs between the two builds."
    status=1
  fi
done <<<"$names_a"

exit "$status"
