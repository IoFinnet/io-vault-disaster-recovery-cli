#!/usr/bin/env bash
# BONY-3613 spike evidence on macOS: unsandboxed baseline vs. an ad-hoc signed App Sandbox bundle
# without network entitlements. Prints RESULT lines.
# Usage: run-macos.sh <binary> <plan-dir> <out-dir>
set -u
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); PLANDIR=$(cd "$2" && pwd)
mkdir -p "$3"; OUT=$(cd "$3" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
MARK="$OUT/.start"; touch "$MARK" # crash reports newer than this belong to this run
# DR_SPIKE_HEADLESS=1 (Fyne on runners without OpenGL) is passed through to every launch.
HL=${DR_SPIKE_HEADLESS:-}

APP="$OUT/DRDesktopSpike.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$HERE/Info.plist" "$APP/Contents/Info.plist"
cp "$BIN" "$APP/Contents/MacOS/dr-desktop"
cp "$PLANDIR"/* "$APP/Contents/Resources/"
codesign --force --sign - --entitlements "$HERE/entitlements.plist" "$APP"
echo "RESULT entitlements: $(codesign -d --entitlements - --xml "$APP" 2>/dev/null | tr -d '\n\t' | grep -oE '<key>[^<]+</key>' | tr '\n' ' ')"
[ "$HL" = 1 ] && echo "RESULT mode: headless (Fyne test driver, no OpenGL window)"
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
  echo "RESULT $name report: $(grep -m1 -oE 'selftest report: .*' "$OUT/$name.log" | grep -oE '"(success|externalFetch|disallowedPath|status|sharesCounted|threshold|error)":("([^"\\]|\\.)*"|[a-z]+)' | tr '\n' ' ')"
  echo "RESULT $name $(tail -1 "$OUT/$name.log")"
}

run 1-baseline-unsandboxed "$BIN" DR_SPIKE_HEADLESS="$HL" DR_SPIKE_BASELINE=1 DR_SPIKE_NO_CSP=1 DR_SPIKE_SELFTEST="$PLANDIR/plan.json"
run 2-control-unsandboxed-must-refuse "$BIN" DR_SPIKE_HEADLESS="$HL"
run 3-sandboxed-direct-exec "$SANDBOXED" DR_SPIKE_HEADLESS="$HL" DR_SPIKE_NO_CSP=1 DR_SPIKE_SELFTEST="$APP/Contents/Resources/plan.json"

# The same bundle launched through LaunchServices, as a user double-clicking it would.
open -n -W --env DR_SPIKE_HEADLESS="$HL" --env DR_SPIKE_NO_CSP=1 --env DR_SPIKE_SELFTEST="$APP/Contents/Resources/plan.json" \
  --stdout "$OUT/3b-sandboxed-open.log" --stderr "$OUT/3b-sandboxed-open.log" "$APP" &
OPEN=$!
( sleep 150; pkill -f "$APP/Contents/MacOS/dr-desktop" ) & W=$!
wait $OPEN; kill $W 2>/dev/null
echo "RESULT 3b-sandboxed-open: $(grep -m1 -oE 'network isolation verified|refusing to start: .*' "$OUT/3b-sandboxed-open.log")"
echo "RESULT 3b-sandboxed-open report: $(grep -m1 -oE 'selftest report: .*' "$OUT/3b-sandboxed-open.log" | grep -oE '"(success|externalFetch|disallowedPath|status|sharesCounted|threshold|error)":("([^"\\]|\\.)*"|[a-z]+)' | tr '\n' ' ')"

# Sandbox denials logged by the kernel and WebKit during the sandboxed runs above.
log show --last 10m --style compact --predicate 'sender == "Sandbox" OR subsystem == "com.apple.WebKit"' 2>/dev/null \
  > "$OUT/3-system.log"
echo "RESULT sandbox denials: $(grep -ciE 'deny' "$OUT/3-system.log") (top: $(grep -oiE 'deny\([0-9]+\) [a-z-]+[^ ]* [^ ]+' "$OUT/3-system.log" | sed 's/([0-9]*)//' | sort | uniq -c | sort -rn | head -5 | tr -s ' ' | tr '\n' ';'))"

# Control: the same bundle re-signed WITH network.client. If the page loads here but not above, the
# webview needs outgoing connections in the App Sandbox. Our own check is skipped (it would refuse).
NC="$OUT/DRDesktopSpikeNetClient.app"
rm -rf "$NC"; cp -R "$APP" "$NC"
codesign --force --sign - --entitlements "$HERE/entitlements-netclient.plist" "$NC"
run 5-control-sandboxed-netclient "$NC/Contents/MacOS/dr-desktop" DR_SPIKE_HEADLESS="$HL" DR_SPIKE_BASELINE=1 DR_SPIKE_NO_CSP=1 \
  DR_SPIKE_SELFTEST="$NC/Contents/Resources/plan.json"
echo "RESULT 5-control-sandboxed-netclient webview requests: $(grep -c 'webview request' "$OUT/5-control-sandboxed-netclient.log")"
echo "RESULT 3-sandboxed-direct-exec webview requests: $(grep -c 'webview request' "$OUT/3-sandboxed-direct-exec.log")"
log show --last 5m --style compact --predicate 'subsystem == "com.apple.WebKit"' 2>/dev/null > "$OUT/5-webkit.log"
echo "RESULT WebKit network process crashes reported by dr-desktop (both runs): $(grep -E '^[0-9: .-]+ +[A-Za-z]+ +(dr-desktop|app)\[' "$OUT/3-system.log" "$OUT/5-webkit.log" | grep -c 'Network Process .* crash')"
echo "RESULT WebKit network process crashes in the netclient run: $(grep -c 'Network Process .* crash' "$OUT/5-webkit.log")"

# Listeners while the sandboxed app idles (launched via LaunchServices), including WebKit's XPC
# helpers, which launchd starts outside our process tree.
open -n --env DR_SPIKE_HEADLESS="$HL" --stderr "$OUT/4-idle.log" "$APP"
sleep 20
P=$(pgrep -f "$APP/Contents/MacOS/dr-desktop" | head -1)
echo "RESULT idle app pid: ${P:-none (app exited, see 4-idle.log: $(tail -1 "$OUT/4-idle.log"))}"
for pid in $P $(pgrep -f 'com.apple.WebKit' || true); do
  echo "RESULT proc $pid $(ps -o comm= -p $pid | xargs basename 2>/dev/null) inet_sockets=$(lsof -nP -a -p $pid -i 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')"
done
[ -n "$P" ] && lsof -nP -a -p $P -i 2>/dev/null | tee "$OUT/4-lsof.txt"
[ -n "$P" ] && kill $P

# Why the webview stays blank: crash reports of WebKit's helpers from all runs above.
"$HERE/collect-crashes.sh" "$MARK" "$OUT"
