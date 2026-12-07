#!/usr/bin/env bash
# BONY-3613 spike: web-UI runtimes other than WKWebView in the same ad-hoc signed App Sandbox without
# network entitlements, each with a network.client control:
#   legacy   WebKitLegacy WebView, renders in the app's own process (legacyprobe.m)
#   electron Electron Mac App Store build, helper apps inherit the sandbox (electron-probe/); also
#            with its fuses turned off (electron-fuses/flip.mjs, needs `npm ci` there first), plus
#            the debugger and run-as-node checks (electron-debug-checks.sh)
#   sciter   Sciter.JS scapp, single process (sciter-probe.htm)
# For each run: did the page render, did fetch() from the page reach the internet, and is every
# process of the app tree sandboxed. Prints RESULT lines. Usage: run-macos-alternatives.sh <out-dir>
set -u
mkdir -p "$1"; OUT=$(cd "$1" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
MARK="$OUT/.start"; touch "$MARK"
ELECTRON_VERSION=45.6.1
case $(uname -m) in arm64) EARCH=arm64 ;; *) EARCH=x64 ;; esac

SBCHECK="$OUT/sbcheck"
clang -o "$SBCHECK" "$HERE/sbcheck.c" || { echo "RESULT sbcheck: build failed"; exit 1; }

descendants() { local c; for c in $(pgrep -P "$1"); do echo "$c"; descendants "$c"; done; }

# run <name> <tag> <exe> [args...]: runs for at most 120s and records the sandbox state of the app and
# its descendants after 1s, then again for the pids an app prints as "<tag> PIDS pid:type ..."
# (Electron lists its helpers that way while they are still up).
run() {
  local name=$1 tag=$2; shift 2
  "$@" > "$OUT/$name.log" 2>&1 &
  local p=$! t=0 pids=""
  rm -f "$OUT/$name-sandbox.txt"
  while kill -0 $p 2>/dev/null; do
    sleep 1; t=$((t + 1))
    [ $t -eq 1 ] && "$SBCHECK" $p $(descendants $p) > "$OUT/$name-sandbox.txt"
    if [ -z "$pids" ] && pids=$(grep -m1 "$tag PIDS" "$OUT/$name.log" | sed "s/.*$tag PIDS //; s/:[A-Za-z]*//g") && [ -n "$pids" ]; then
      "$SBCHECK" $pids > "$OUT/$name-sandbox.txt"
    fi
    [ $t -ge 120 ] && kill $p
  done
  wait $p; echo "exit=$?" >> "$OUT/$name.log"
  echo "RESULT $name: $(grep -m1 "$tag RESULT" "$OUT/$name.log" | sed "s/.*$tag RESULT //") · $(grep -m1 -E "$tag .*tcp" "$OUT/$name.log" | sed "s/.*$tag //") · $(tail -1 "$OUT/$name.log")"
  if [ -s "$OUT/$name-sandbox.txt" ]; then
    echo "RESULT $name processes: $(wc -l < "$OUT/$name-sandbox.txt" | tr -d ' '), not sandboxed: $(grep -c 'sandboxed=NO' "$OUT/$name-sandbox.txt") ($(grep 'sandboxed=NO' "$OUT/$name-sandbox.txt" | awk '{print $3}' | tr '\n' ' '))"
  else
    echo "RESULT $name processes: app exited before the sandbox check"
  fi
}

plist() { # <out> <executable> <bundle-id> <name>
  sed -e "s/com.iofinnet.dr-desktop-spike/$3/" -e "s/>dr-desktop</>$2</" -e "s/DR Desktop Spike/$4/" \
    "$HERE/Info.plist" > "$1"
}

# --- legacy WebKit WebView -------------------------------------------------------------------------
LBIN="$OUT/legacyprobe"
if clang -fobjc-arc -mmacosx-version-min=11.0 -framework Cocoa -framework WebKit -o "$LBIN" "$HERE/legacyprobe.m"; then
  for v in sandboxed:entitlements.plist netclient:entitlements-netclient.plist; do
    A="$OUT/Legacy-${v%%:*}.app"; rm -rf "$A"; mkdir -p "$A/Contents/MacOS"
    plist "$A/Contents/Info.plist" legacyprobe com.iofinnet.dr-legacy-spike "Legacy Probe Spike"
    cp "$LBIN" "$A/Contents/MacOS/legacyprobe"
    codesign --force --sign - --entitlements "$HERE/${v#*:}" "$A"
  done
  run legacy-1-unsandboxed LEGACY "$LBIN"
  run legacy-2-sandboxed LEGACY "$OUT/Legacy-sandboxed.app/Contents/MacOS/legacyprobe"
  run legacy-3-sandboxed-netclient LEGACY "$OUT/Legacy-netclient.app/Contents/MacOS/legacyprobe"
else
  echo "RESULT legacy: build failed"
fi

# --- Electron (Mac App Store build) ----------------------------------------------------------------
EZIP="electron-v$ELECTRON_VERSION-mas-$EARCH.zip"
EURL="https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION"
ESUM=$(curl -fsSL "$EURL/SHASUMS256.txt" | awk -v f="$EZIP" '{n = $2; sub(/^\*/, "", n); if (n == f) print $1}')
if [ -n "$ESUM" ] && curl -fsSL -o "$OUT/$EZIP" "$EURL/$EZIP" &&
  (cd "$OUT" && echo "$ESUM  $EZIP" | shasum -a 256 -c - >/dev/null); then
  echo "RESULT electron: $EZIP $(stat -f %z "$OUT/$EZIP") bytes, checksum ok"
  rm -rf "$OUT/electron"; mkdir -p "$OUT/electron"; ditto -x -k "$OUT/$EZIP" "$OUT/electron"
  for v in sandboxed:entitlements-electron-parent.plist netclient:entitlements-electron-parent-netclient.plist fused:entitlements-electron-parent.plist sealed:entitlements-electron-parent.plist; do
    A="$OUT/Electron-${v%%:*}.app"; rm -rf "$A"; ditto "$OUT/electron/Electron.app" "$A"
    mkdir -p "$A/Contents/Resources/app"; cp "$HERE"/electron-probe/* "$A/Contents/Resources/app/"
    # Fuses live in the framework binary; flip them before signing, which seals the result.
    if [ "${v%%:*}" = fused ]; then
      node "$HERE/electron-fuses/flip.mjs" "$A" || echo "RESULT fuses: flip failed"
    fi
    # The app as it would ship: app.asar with its hash in Info.plist and the integrity fuses on.
    if [ "${v%%:*}" = sealed ]; then
      node "$HERE/electron-fuses/seal.mjs" "$A" "$A/Contents/Resources/app" || echo "RESULT seal: failed"
    fi
    /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier com.iofinnet.dr-electron-spike" \
      -c "Add :ElectronTeamID string SPIKE00000" "$A/Contents/Info.plist"
    # Inside out: nested code first, helper apps with the inheriting entitlements, the app last.
    find "$A/Contents/Frameworks" \( -name '*.dylib' -o -path '*/Helpers/*' \) -type f -exec codesign --force --sign - {} \;
    for fw in "$A"/Contents/Frameworks/*.framework; do codesign --force --sign - "$fw"; done
    # The Go sidecar (stand-in for the recovery code) inherits the sandbox like the helpers do.
    if [ -n "${EPROBE_SIDECAR_BIN:-}" ]; then
      cp "$EPROBE_SIDECAR_BIN" "$A/Contents/MacOS/eprobe-sidecar"
      codesign --force --sign - --entitlements "$HERE/entitlements-electron-child.plist" "$A/Contents/MacOS/eprobe-sidecar"
    fi
    # The x64 zip also ships an unsigned login helper; an unsigned subcomponent leaves the app unsigned.
    for h in "$A"/Contents/Frameworks/*.app "$A"/Contents/Library/LoginItems/*.app; do
      [ -d "$h" ] || continue
      codesign --force --sign - --entitlements "$HERE/entitlements-electron-child.plist" "$h"
    done
    codesign --force --sign - --entitlements "$HERE/${v#*:}" "$A"
    echo "RESULT electron ${v%%:*} signature: $(codesign --verify --deep --strict "$A" 2>&1 | tail -1 | grep . || echo valid)"
  done
  echo "RESULT electron app size: $(du -sh "$OUT/Electron-sandboxed.app" | cut -f1), sealed: $(du -sh "$OUT/Electron-sealed.app" | cut -f1)"
  # Two copies of the sealed app changed after install, re-signed ad hoc so only Electron's own check
  # can stop them: the archive edited in place, and the archive replaced by a plain app folder. The
  # changed code prints HACKED instead of EPROBE.
  ditto "$OUT/Electron-sealed.app" "$OUT/Electron-edited.app"
  node "$HERE/electron-fuses/seal.mjs" tamper "$OUT/Electron-edited.app/Contents/Resources/app.asar"
  ditto "$OUT/Electron-sealed.app" "$OUT/Electron-swapped.app"
  rm "$OUT/Electron-swapped.app/Contents/Resources/app.asar"
  mkdir -p "$OUT/Electron-swapped.app/Contents/Resources/app"; cp "$HERE"/electron-probe/* "$OUT/Electron-swapped.app/Contents/Resources/app/"
  sed -i '' 's/`EPROBE /`HACKED /' "$OUT/Electron-swapped.app/Contents/Resources/app/main.js"
  for t in edited swapped; do
    codesign --force --sign - --entitlements "$HERE/entitlements-electron-parent.plist" "$OUT/Electron-$t.app"
  done
  run electron-1-sandboxed EPROBE "$OUT/Electron-sandboxed.app/Contents/MacOS/Electron"
  run electron-2-sandboxed-netclient EPROBE "$OUT/Electron-netclient.app/Contents/MacOS/Electron"
  run electron-3-sandboxed-fused EPROBE "$OUT/Electron-fused.app/Contents/MacOS/Electron"
  run electron-4-sandboxed-sealed EPROBE "$OUT/Electron-sealed.app/Contents/MacOS/Electron"
  run electron-5-sealed-asar-edited EPROBE "$OUT/Electron-edited.app/Contents/MacOS/Electron"
  run electron-6-sealed-asar-swapped-for-folder EPROBE "$OUT/Electron-swapped.app/Contents/MacOS/Electron"
  for n in electron-5-sealed-asar-edited electron-6-sealed-asar-swapped-for-folder; do
    echo "RESULT $n: changed code ran=$(grep -q HACKED "$OUT/$n.log" && echo YES || echo no) · $(grep -m1 -iE 'integrity|asar|FATAL|Error' "$OUT/$n.log" | cut -c1-200 | grep . || echo 'no error') · $(tail -1 "$OUT/$n.log")"
  done
  # The control is the unfused sandboxed app with main.js's guard off, then the app as it would ship.
  . "$HERE/electron-debug-checks.sh"
  for v in control-unfused:sandboxed:1 fused:fused:0; do
    IFS=: read -r label app allow <<< "$v"
    debug_checks "$label" "$allow" "$OUT/Electron-$app.app/Contents/MacOS/Electron" \
      "$OUT/Electron-$app.app/Contents/Resources/app" "$OUT/Electron-$app.app/"
  done
  grep -hE 'EPROBE (renderer gone|child process gone|load failed)' "$OUT"/electron-*.log | sort | uniq -c | sed 's/^/RESULT electron event: /'
  rm -rf "$OUT/electron" "$OUT/$EZIP" "$OUT"/Electron-*.app
else
  echo "RESULT electron: download or checksum failed"
fi

# --- Sciter.JS scapp -------------------------------------------------------------------------------
SDK=https://gitlab.com/sciter-engine/sciter-js-sdk
SREV=$(curl -fsSL "https://gitlab.com/api/v4/projects/sciter-engine%2Fsciter-js-sdk/repository/commits?per_page=1" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
if [ -n "$SREV" ] && curl -fsSL -o "$OUT/scapp" "$SDK/-/raw/$SREV/bin/macosx/scapp" &&
  curl -fsSL -o "$OUT/libsciter.dylib" "$SDK/-/raw/$SREV/bin/macosx/libsciter.dylib"; then
  echo "RESULT sciter: SDK commit $SREV, libsciter.dylib $(stat -f %z "$OUT/libsciter.dylib") bytes"
  for v in sandboxed:entitlements.plist netclient:entitlements-netclient.plist; do
    A="$OUT/Sciter-${v%%:*}.app"; rm -rf "$A"; mkdir -p "$A/Contents/MacOS" "$A/Contents/Resources"
    plist "$A/Contents/Info.plist" scapp com.iofinnet.dr-sciter-spike "Sciter Probe Spike"
    cp "$OUT/scapp" "$OUT/libsciter.dylib" "$A/Contents/MacOS/"; chmod +x "$A/Contents/MacOS/scapp"
    cp "$HERE/sciter-probe.htm" "$A/Contents/Resources/"
    codesign --force --sign - "$A/Contents/MacOS/libsciter.dylib"
    codesign --force --sign - --entitlements "$HERE/${v#*:}" "$A"
  done
  # Baseline outside the sandbox (from a plain copy), to tell a sandbox failure from a runner one.
  mkdir -p "$OUT/sciter-plain"; cp "$OUT/scapp" "$OUT/libsciter.dylib" "$HERE/sciter-probe.htm" "$OUT/sciter-plain/"
  chmod +x "$OUT/sciter-plain/scapp"
  run sciter-0-unsandboxed SPROBE "$OUT/sciter-plain/scapp" "$OUT/sciter-plain/sciter-probe.htm"
  echo "RESULT sciter-0-unsandboxed page: $(grep -oE 'SPROBE .*' "$OUT/sciter-0-unsandboxed.log" | sed 's/SPROBE //' | tr '\n' ';')"
  for v in 1-sandboxed:sandboxed 2-sandboxed-netclient:netclient; do
    A="$OUT/Sciter-${v#*:}.app"
    run "sciter-${v%%:*}" SPROBE "$A/Contents/MacOS/scapp" "$A/Contents/Resources/sciter-probe.htm"
    echo "RESULT sciter-${v%%:*} page: $(grep -oE 'SPROBE .*' "$OUT/sciter-${v%%:*}.log" | sed 's/SPROBE //' | tr '\n' ';')"
  done
else
  echo "RESULT sciter: download failed"
fi

"$HERE/collect-crashes.sh" "$MARK" "$OUT"
