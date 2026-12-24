#!/usr/bin/env bash
#
# package.sh: turns the built binaries and their SBOMs into the files a release publishes.
#
# Usage:
#   SOURCE_DATE_EPOCH=<unix time> scripts/release/package.sh <version> <bin dir> <out dir>
#
# <bin dir> holds the six binaries `make build` writes and, in <bin dir>/sbom, the six SBOMs
# `make sbom` writes. <out dir> must not exist yet. It receives, for each target:
#
#   recovery-tool-<target>-<version>.tar.gz    the binary, mode 0755
#   recovery-tool-<target>-<version>.cdx.json  its CycloneDX SBOM
#
# and SHA256SUMS, with the SHA-256 of every file above and of every binary inside the archives,
# so a user can check either the download or the extracted binary.
#
# The archives are reproducible: entries sorted, owner and group 0, fixed mode, every mtime set
# to SOURCE_DATE_EPOCH (CI uses the commit time) and no name or time in the gzip header. The same
# binaries, version and SOURCE_DATE_EPOCH always give the same bytes.
#
# Each SBOM is copied with its main component's version set to v<version>, in place of the
# pseudo-version cyclonedx-gomod derives from git (the files in <bin dir>/sbom are not changed).
#
# Needs GNU tar, GNU gzip and GNU coreutils (any Linux distribution; on macOS, install them and
# put them first on PATH) and jq.
set -euo pipefail
# Byte order for every sort and glob, whatever the caller's locale.
export LC_ALL=C

for tool in tar gzip sha256sum jq; do
  if ! command -v "$tool" >/dev/null; then
    echo "error: $tool is required" >&2
    exit 2
  fi
done
tar_version="$(tar --version 2>&1 | head -n 1 || true)"
if [[ "$tar_version" != *"GNU tar"* ]]; then
  echo "error: GNU tar is required (tar --sort, --mtime, --owner); found: $tar_version" >&2
  exit 2
fi
# Other gzips (macOS ships the BSD one) may accept --no-name but are not known to write the
# same bytes as GNU gzip, so the archives would not match a release.
gzip_version="$(gzip --version 2>&1 | head -n 1 || true)"
if [[ "$gzip_version" != "gzip 1."* ]]; then
  echo "error: GNU gzip is required (byte-identical archives); found: $gzip_version" >&2
  exit 2
fi

if [ "$#" -ne 3 ]; then
  echo "usage: SOURCE_DATE_EPOCH=<unix time> $0 <version> <bin dir> <out dir>" >&2
  exit 2
fi
version="$1"
bin_dir="$2"
out_dir="$3"

case "$version" in
  "" | v* | */* | *[[:space:]]*)
    echo "error: version must be bare (1.2.3, not v1.2.3) and contain no slash or space: '$version'" >&2
    exit 2
    ;;
esac
if ! [[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]]; then
  echo "error: set SOURCE_DATE_EPOCH to a unix time (for example: git log -1 --format=%ct)" >&2
  exit 2
fi
if [ -e "$out_dir" ]; then
  echo "error: $out_dir already exists" >&2
  exit 2
fi

# <binary file> <archive and SBOM name>. The names match the releases before this script.
targets=(
  "recovery-tool-linux-amd64 recovery-tool-linux-amd64"
  "recovery-tool-linux-arm64 recovery-tool-linux-arm64"
  "recovery-tool-freebsd-amd64 recovery-tool-freebsd-amd64"
  "recovery-tool-freebsd-arm64 recovery-tool-freebsd-arm64"
  "recovery-tool-mac recovery-tool-mac"
  "recovery-tool.exe recovery-tool-windows"
)

mkdir -p "$out_dir"
for entry in "${targets[@]}"; do
  read -r binary name <<<"$entry"
  for f in "$bin_dir/$binary" "$bin_dir/sbom/$binary.cdx.json"; do
    if [ ! -f "$f" ]; then
      echo "error: $f is missing" >&2
      exit 1
    fi
  done

  tar --create --format=gnu --sort=name \
    --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --mode=0755 \
    --directory="$bin_dir" "$binary" |
    gzip -9 --no-name >"$out_dir/$name-$version.tar.gz"

  # The derived version also appears in the main component's purl and bom-ref, and in the
  # dependency graph that refers to it, so every "@<derived>" becomes "@v<version>".
  jq --arg new "v$version" '
    .metadata.component.version as $old
    | if ($old | type) != "string" or $old == "" then
        error("the SBOM has no main component version")
      else . end
    | walk(if type == "string" then (split("@" + $old) | join("@" + $new)) else . end)
    | .metadata.component.version = $new
  ' "$bin_dir/sbom/$binary.cdx.json" >"$out_dir/$name-$version.cdx.json"
done

# Published files first, then the binaries inside the archives, each group sorted by name.
{
  (cd "$out_dir" && sha256sum -- *.tar.gz *.cdx.json)
  for entry in "${targets[@]}"; do
    read -r binary _ <<<"$entry"
    (cd "$bin_dir" && sha256sum -- "$binary")
  done | sort -k2
} >"$out_dir/SHA256SUMS"

(cd "$out_dir" && sha256sum --check --quiet --ignore-missing SHA256SUMS)
echo "Wrote $(find "$out_dir" -type f | wc -l | tr -d ' ') files to $out_dir:"
cat "$out_dir/SHA256SUMS"
