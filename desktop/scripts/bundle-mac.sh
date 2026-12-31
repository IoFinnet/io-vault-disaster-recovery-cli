#!/usr/bin/env bash
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
#
# Builds the macOS app in the App Sandbox with no network (docs/security/network-isolation.md):
# Electron's Mac App Store build with the app, a release build of the sidecar, and every binary
# signed inside out with the entitlements in desktop/macos. The signature is what turns the
# sandbox on: the kernel applies it when the app starts.
#
# Usage: scripts/bundle-mac.sh <output dir> [signing identity] [team id]
# The identity defaults to "-" (ad hoc, for CI and local runs) and the team id to a placeholder.
# Signing with a Developer ID and notarising is BONY-63; the installer is BONY-4402.
# Run on macOS from desktop/, after `npm ci`.

set -euo pipefail

out=$1
identity=${2:--}
team=${3:-DEVTEAM000}
desktop=$(cd "$(dirname "$0")/.." && pwd)
version=$(cd "$desktop" && node -p 'require("./package.json").devDependencies.electron')
arch=$(uname -m | sed 's/x86_64/x64/')

mkdir -p "$out"
zip="electron-v$version-mas-$arch.zip"
url="https://github.com/electron/electron/releases/download/v$version"
sum=$(curl -fsSL "$url/SHASUMS256.txt" | awk -v f="$zip" '{n = $2; sub(/^\*/, "", n); if (n == f) print $1}')
[[ -n $sum ]] || { echo "no checksum for $zip" >&2; exit 1; }
[[ -f "$out/$zip" ]] || curl -fsSL -o "$out/$zip" "$url/$zip"
(cd "$out" && echo "$sum  $zip" | shasum -a 256 -c - >/dev/null)

app="$out/DR Recovery.app"
rm -rf "$app" "$out/electron"
ditto -x -k "$out/$zip" "$out/electron"
ditto "$out/electron/Electron.app" "$app"
rm -rf "$out/electron"

# The app's code, without tests or development files, as a release build.
res="$app/Contents/Resources"
mkdir -p "$res/app"
cp "$desktop/package.json" "$res/app/"
for d in main renderer sidecar; do
  ditto "$desktop/$d" "$res/app/$d"
done
find "$res/app" -name '*.test.js' -delete
node "$desktop/scripts/release-build.mjs" "$res/app"

# A release build of the sidecar: no devunisolated tag, so it checks its own isolation.
(cd "$desktop/.." && CGO_ENABLED=0 go build -trimpath -o "$res/dr-sidecar" ./cmd/dr-sidecar)

/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier com.iofinnet.dr-desktop" \
  -c "Set :CFBundleName DR Recovery" -c "Add :ElectronTeamID string $team" "$app/Contents/Info.plist"

parent=$(mktemp)
sed "s/TEAMID/$team/" "$desktop/macos/entitlements.plist" >"$parent"
inherit="$desktop/macos/entitlements-inherit.plist"

# Inside out: libraries and helper binaries, frameworks, the sidecar and helper apps with the
# inheriting entitlements, the app last.
find "$app/Contents/Frameworks" \( -name '*.dylib' -o -path '*/Helpers/*' \) -type f -exec codesign --force --sign "$identity" {} \;
for fw in "$app"/Contents/Frameworks/*.framework; do codesign --force --sign "$identity" "$fw"; done
codesign --force --sign "$identity" --entitlements "$inherit" "$res/dr-sidecar"
for h in "$app"/Contents/Frameworks/*.app "$app"/Contents/Library/LoginItems/*.app; do
  [[ -d $h ]] || continue
  codesign --force --sign "$identity" --entitlements "$inherit" "$h"
done
codesign --force --sign "$identity" --entitlements "$parent" "$app"
rm -f "$parent"
codesign --verify --deep --strict "$app"
echo "$app"
