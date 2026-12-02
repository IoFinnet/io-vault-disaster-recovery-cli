#!/usr/bin/env bash
# BONY-3613 spike evidence on macOS: unsandboxed baseline vs. an ad-hoc signed App Sandbox bundle
# without network entitlements. Prints RESULT lines.
# Usage: run-macos.sh <binary> <plan-dir> <out-dir>
set -u
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); PLANDIR=$(cd "$2" && pwd); OUT=$3
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"

APP="$OUT/DRDesktopSpike.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$HERE/Info.plist" "$APP/Contents/Info.plist"
cp "$BIN" "$APP/Contents/MacOS/dr-desktop"
cp "$PLANDIR"/* "$APP/Contents/Resources/"
codesign --force --sign - --entitlements "$HERE/entitlements.plist" "$APP"
echo "RESULT entitlements: $(codesign -d --entitlements - --xml "$APP" 2>/dev/null | tr -d '\n\t' | grep -oE '<key>[^<]+</key>' | tr '\n' ' ')"
SANDBOXED="$APP/Contents/MacOS/dr-desktop"

run() { # <name> <exe> [VAR=value ...]
  local name=$1 exe=$2; shift 2
  env "$@" "$exe" > "$OUT/$name.log" 2>&1 &
  local p=$!
  ( sleep 150; kill $p 2>/dev/null ) & local w=$!
  wait $p; local rc=$?
  kill $w 2>/dev/null
  echo "exit=$rc" >> "$OUT/$name.log"
  echo "RESULT $name: $(grep -m1 -oE 'network isolation verified|refusing to start: .*|SPIKE BASELINE' "$OUT/$name.log")"
  echo "RESULT $name report: $(grep -m1 -oE 'selftest report: .*' "$OUT/$name.log" | grep -oE '"(success|externalFetch|disallowedPath)":("([^"\\]|\\.)*"|[a-z]+)' | tr '\n' ' ')"
  echo "RESULT $name $(tail -1 "$OUT/$name.log")"
}

run 1-baseline-unsandboxed "$BIN" DR_SPIKE_BASELINE=1 DR_SPIKE_NO_CSP=1 DR_SPIKE_SELFTEST="$PLANDIR/plan.json"
run 2-control-unsandboxed-must-refuse "$BIN"
run 3-sandboxed "$SANDBOXED" DR_SPIKE_NO_CSP=1 DR_SPIKE_SELFTEST="$APP/Contents/Resources/plan.json"

# Listeners while the sandboxed app idles, including WebKit's XPC helpers (launched by launchd).
"$SANDBOXED" > "$OUT/4-idle.log" 2>&1 &
P=$!
sleep 20
for pid in $P $(pgrep -f 'com.apple.WebKit' || true); do
  echo "RESULT proc $pid $(ps -o comm= -p $pid | xargs basename 2>/dev/null) inet_sockets=$(lsof -nP -a -p $pid -i 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')"
done
lsof -nP -a -p $P -i 2>/dev/null | tee "$OUT/4-lsof.txt"
kill $P 2>/dev/null; wait $P 2>/dev/null
