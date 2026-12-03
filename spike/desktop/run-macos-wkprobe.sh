#!/usr/bin/env bash
# BONY-3613 spike: the bare WKWebView probe (wkprobe.m, no Wails) unsandboxed, in the App Sandbox
# without network entitlements, and re-signed WITH network.client as a control. Both bundles are
# ad-hoc signed exactly like the dr-desktop ones, so the only difference is network.client.
# Prints RESULT lines. Usage: run-macos-wkprobe.sh <out-dir>
set -u
mkdir -p "$1"; OUT=$(cd "$1" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
MARK="$OUT/.wkprobe-start"; touch "$MARK"

BIN="$OUT/wkprobe"
clang -fobjc-arc -mmacosx-version-min=11.0 -framework Cocoa -framework WebKit -o "$BIN" "$HERE/wkprobe.m" || {
  echo "RESULT wkprobe: build failed"; exit 1; }

bundle() { # <app-dir> <entitlements>
  rm -rf "$1"; mkdir -p "$1/Contents/MacOS"
  sed -e 's/dr-desktop-spike/dr-wkprobe-spike/' -e 's/>dr-desktop</>wkprobe</' -e 's/DR Desktop Spike/WK Probe Spike/' \
    "$HERE/Info.plist" > "$1/Contents/Info.plist"
  cp "$BIN" "$1/Contents/MacOS/wkprobe"
  codesign --force --sign - --entitlements "$2" "$1"
}
SB="$OUT/WKProbe.app"; NC="$OUT/WKProbeNetClient.app"
bundle "$SB" "$HERE/entitlements.plist"
bundle "$NC" "$HERE/entitlements-netclient.plist"

run() { # <name> <exe>
  local start; start=$(date '+%Y-%m-%d %H:%M:%S')
  "$2" > "$OUT/$1.log" 2>&1 &
  local p=$!
  ( sleep 90; kill $p 2>/dev/null ) & local w=$!
  wait $p; local rc=$?
  kill $w 2>/dev/null
  echo "exit=$rc" >> "$OUT/$1.log"
  # The system log for this run's window only, so runs are never mixed up.
  log show --start "$start" --style compact --predicate 'sender == "Sandbox" OR subsystem == "com.apple.WebKit"' \
    2>/dev/null > "$OUT/$1-system.log"
  echo "RESULT $1: $(grep -m1 'WKPROBE sandboxed' "$OUT/$1.log" | cut -d' ' -f2-) · $(grep -m1 'WKPROBE app tcp' "$OUT/$1.log" | cut -d' ' -f2-)"
  echo "RESULT $1: $(grep -m1 'WKPROBE RESULT' "$OUT/$1.log" | cut -d' ' -f3- || true) $(tail -1 "$OUT/$1.log")"
  echo "RESULT $1 WebKit log: web process failed to launch=$(grep -c 'web process failed to launch' "$OUT/$1-system.log") crashes=$(grep -c 'processDidTerminate.*reason=Crash' "$OUT/$1-system.log") pages finished=$(grep -c 'didFinishLoadForFrame' "$OUT/$1-system.log")"
}

run wkprobe-1-unsandboxed "$BIN"
run wkprobe-2-sandboxed "$SB/Contents/MacOS/wkprobe"
run wkprobe-3-sandboxed-netclient "$NC/Contents/MacOS/wkprobe"

"$HERE/collect-crashes.sh" "$MARK" "$OUT/wkprobe"
