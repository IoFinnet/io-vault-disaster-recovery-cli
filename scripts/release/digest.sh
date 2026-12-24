#!/usr/bin/env bash
#
# digest.sh: prints one SHA-256 for a directory tree: the SHA-256 of the sorted list of every
# regular file's SHA-256 and relative path.
#
# Usage:
#   scripts/release/digest.sh <dir>
#
# The reproduce job prints it for the build artifact it compared (binaries and SBOMs), and the
# release job checks that the artifact it is about to sign gives the same digest. Any change to
# a file's content or name, and any added or missing file, changes the digest.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: $0 <dir>" >&2
  exit 2
fi

listing="$(cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum)"
if [ -z "$listing" ]; then
  echo "error: $1 holds no files" >&2
  exit 1
fi
sha256sum <<<"$listing" | cut -d' ' -f1
