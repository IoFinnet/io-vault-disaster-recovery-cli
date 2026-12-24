#!/usr/bin/env bash
#
# check-release.sh: fails unless the GitHub release of a version is complete and points at the
# expected commit.
#
# Usage:
#   GH_TOKEN=<token> scripts/release/check-release.sh <owner/repo> <version> <commit sha> <draft|published> [<dist dir>]
#
# <version> is bare (1.2.3); the tag is v<version>. Checks that:
#   - the tag v<version> exists and points at <commit sha>;
#   - exactly one release has that tag, and it is a draft or published as asked;
#   - its files are exactly the 14 files package.sh writes plus SHA256SUMS.sigstore.json, all
#     fully uploaded and not empty;
#   - its notes have a non-empty "sha256sum:" line for each of the six binaries.
# With <dist dir> (the directory package.sh wrote, with the bundle added), also that every
# uploaded file has the size of the local one and, where GitHub reports a digest, the same
# SHA-256, and that the notes give the SHA-256 that SHA256SUMS lists for each binary.
#
# The release workflow runs it on the draft before publishing it, and when a commit that needs
# no new version already has a release tag, so a half-finished release fails the run instead
# of passing as "nothing to release". A token that cannot push does not see drafts.
set -euo pipefail
export LC_ALL=C

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "usage: GH_TOKEN=<token> $0 <owner/repo> <version> <commit sha> <draft|published> [<dist dir>]" >&2
  exit 2
fi
repo="$1"
version="$2"
sha="$3"
state="$4"
dist="${5:-}"

if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]; then
  echo "error: '$version' is not a bare semantic version" >&2
  exit 2
fi
if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: '$sha' is not a full commit SHA" >&2
  exit 2
fi
case "$state" in
  draft) want_draft=true ;;
  published) want_draft=false ;;
  *)
    echo "error: state must be 'draft' or 'published', not '$state'" >&2
    exit 2
    ;;
esac
tag="v$version"

# The binaries, and the file names the release publishes (package.sh names).
binaries=(recovery-tool-mac recovery-tool-linux-amd64 recovery-tool-linux-arm64
  recovery-tool-freebsd-amd64 recovery-tool-freebsd-arm64 recovery-tool.exe)
expected=(SHA256SUMS SHA256SUMS.sigstore.json)
for name in recovery-tool-linux-amd64 recovery-tool-linux-arm64 recovery-tool-freebsd-amd64 \
  recovery-tool-freebsd-arm64 recovery-tool-mac recovery-tool-windows; do
  expected+=("$name-$version.tar.gz" "$name-$version.cdx.json")
done

failed=0
fail() {
  echo "::error::Release $tag: $1"
  failed=1
}

# 1. The tag points at the commit. A lightweight tag points at the commit itself.
if ! ref="$(gh api "repos/$repo/git/ref/tags/$tag" --jq '[.object.type, .object.sha] | @tsv' 2>&1)"; then
  echo "::error::Release $tag: cannot read the tag: $ref"
  exit 1
fi
if [ "$ref" != "commit"$'\t'"$sha" ]; then
  echo "::error::Release $tag: the tag points at '$ref', not at commit $sha."
  exit 1
fi

# 2. Exactly one release with this tag.
releases="$(gh api --paginate "repos/$repo/releases?per_page=100" --jq ".[] | select(.tag_name == \"$tag\")" | jq -s '.')"
count="$(jq 'length' <<<"$releases")"
if [ "$count" -ne 1 ]; then
  echo "::error::Release $tag: expected one release with this tag, found $count (a token that cannot push does not see drafts)."
  exit 1
fi
release="$(jq '.[0]' <<<"$releases")"
if [ "$(jq '.draft' <<<"$release")" != "$want_draft" ]; then
  fail "expected draft=$want_draft, found draft=$(jq '.draft' <<<"$release")."
fi

# 3. Exactly the expected files, fully uploaded and not empty.
have="$(jq -r '.assets[].name' <<<"$release" | sort)"
want="$(printf '%s\n' "${expected[@]}" | sort)"
if [ "$have" != "$want" ]; then
  fail "the release files differ from the expected set:"
  diff <(echo "$want") <(echo "$have") | sed -n 's/^</  missing: /p; s/^>/  unexpected: /p' || true
fi
bad="$(jq -r '.assets[] | select(.state != "uploaded" or .size == 0) | "\(.name) (\(.state), \(.size) bytes)"' <<<"$release")"
if [ -n "$bad" ]; then
  fail "files not fully uploaded or empty: $(tr '\n' ' ' <<<"$bad")"
fi

# 4. One non-empty sha256sum line per binary in the notes.
body="$(jq -r '.body // ""' <<<"$release")"
lines="$(grep -cE '^sha256sum: [0-9a-f]{64}$' <<<"$body" || true)"
if [ "$lines" -ne "${#binaries[@]}" ]; then
  fail "the notes have $lines valid 'sha256sum:' lines, expected ${#binaries[@]}."
fi

# 5. Against the local files, when given.
if [ -n "$dist" ]; then
  for name in "${expected[@]}"; do
    file="$dist/$name"
    if [ ! -f "$file" ]; then
      fail "local file $file is missing."
      continue
    fi
    size="$(wc -c <"$file" | tr -d ' ')"
    remote="$(jq -r --arg n "$name" '.assets[] | select(.name == $n) | "\(.size)\t\(.digest // "")"' <<<"$release")"
    [ -n "$remote" ] || continue # already reported as missing
    IFS=$'\t' read -r remote_size remote_digest <<<"$remote"
    if [ "$remote_size" != "$size" ]; then
      fail "$name is $remote_size bytes on the release, $size bytes locally."
    fi
    if [ -n "$remote_digest" ] && [ "$remote_digest" != "sha256:$(sha256sum "$file" | cut -d' ' -f1)" ]; then
      fail "$name on the release has digest $remote_digest, which does not match the local file."
    fi
  done
  for binary in "${binaries[@]}"; do
    sum="$(awk -v f="$binary" '$2 == f { print $1 }' "$dist/SHA256SUMS")"
    if [ -z "$sum" ] || ! grep -qxF "sha256sum: $sum" <<<"$body"; then
      fail "the notes do not give the SHA-256 that SHA256SUMS lists for $binary ('$sum')."
    fi
  done
fi

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "Release $tag is complete: $state, tag at $sha, ${#expected[@]} files, a SHA-256 for each binary in the notes."
