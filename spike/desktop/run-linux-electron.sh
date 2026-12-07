#!/usr/bin/env bash
# BONY-3613 spike: Electron on Linux inside the same jail as dr-desktop (internal/netjail: a new user
# and network namespace with only loopback), plus a baseline without the jail. For each run: did the
# page render, did fetch() from the page and a TCP connect from the main process reach the internet,
# and is every Electron process in the jail's network namespace. Then the same with Electron's fuses
# turned off (electron-fuses/flip.mjs, needs `npm ci` there first) and the debugger and run-as-node
# checks (electron-debug-checks.sh). Prints RESULT lines. Usage: run-linux-electron.sh <out-dir>
set -u
mkdir -p "$1"; OUT=$(cd "$1" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
ELECTRON_VERSION=45.6.1

EZIP="electron-v$ELECTRON_VERSION-linux-x64.zip"
EURL="https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION"
ESUM=$(curl -fsSL "$EURL/SHASUMS256.txt" | awk -v f="$EZIP" '{n = $2; sub(/^\*/, "", n); if (n == f) print $1}')
if ! { [ -n "$ESUM" ] && curl -fsSL -o "$OUT/$EZIP" "$EURL/$EZIP" &&
  (cd "$OUT" && echo "$ESUM  $EZIP" | sha256sum -c - >/dev/null); }; then
  echo "RESULT electron: download or checksum failed"; exit 1
fi
rm -rf "$OUT/electron"; mkdir -p "$OUT/electron"; unzip -q "$OUT/$EZIP" -d "$OUT/electron"
mkdir -p "$OUT/electron/resources/app"; cp "$HERE"/electron-probe/* "$OUT/electron/resources/app/"
# The Go sidecar (stand-in for the recovery code) next to the Electron executable.
[ -n "${EPROBE_SIDECAR_BIN:-}" ] && cp "$EPROBE_SIDECAR_BIN" "$OUT/electron/eprobe-sidecar"
echo "RESULT electron: $EZIP, checksum ok, unpacked $(du -sh "$OUT/electron" | cut -f1)"
rm -rf "$OUT/electron-fused"; cp -a "$OUT/electron" "$OUT/electron-fused"
node "$HERE/electron-fuses/flip.mjs" "$OUT/electron-fused/electron" || echo "RESULT fuses: flip failed"

HOSTNS=$(readlink /proc/self/ns/net)

# run <name> <jail|nojail> <electron executable>: Xvfb stays outside, Electron runs inside the jail
# and reaches the display through the X socket file, as dr-desktop does. The jail is ejail (built
# from spike/desktop/ejail, path in EPROBE_JAIL_BIN), which creates the namespaces like netjail.
run() {
  local name=$1 mode=$2 exe=$3 jail=()
  [ "$mode" = jail ] && jail=("$EPROBE_JAIL_BIN")
  xvfb-run -a "${jail[@]}" "$exe" > "$OUT/$name.log" 2>&1 &
  local p=$! t=0 pids=""
  while kill -0 $p 2>/dev/null; do
    sleep 1; t=$((t + 1))
    if [ -z "$pids" ] && pids=$(grep -m1 'EPROBE PIDS' "$OUT/$name.log" | sed 's/.*EPROBE PIDS //; s/:[A-Za-z]*//g') && [ -n "$pids" ]; then
      for q in $pids; do
        local ns; ns=$(readlink /proc/$q/ns/net 2>/dev/null || echo gone)
        echo "pid $q $(cat /proc/$q/comm 2>/dev/null) net=$ns host=$([ "$ns" = "$HOSTNS" ] && echo YES || echo no)" \
          "tcp_listen=$(awk 'FNR>1 && $4=="0A"' /proc/$q/net/tcp /proc/$q/net/tcp6 2>/dev/null | wc -l)" \
          "ifaces=$(awk -F: 'NR>2{gsub(/ /,"",$1); printf "%s,", $1}' /proc/$q/net/dev 2>/dev/null)"
      done > "$OUT/$name-procs.txt"
    fi
    [ $t -ge 120 ] && kill $p
  done
  wait $p; echo "exit=$?" >> "$OUT/$name.log"
  echo "RESULT $name: $(grep -m1 'EPROBE RESULT' "$OUT/$name.log" | sed 's/.*EPROBE RESULT //') · $(grep -m1 'EPROBE main tcp' "$OUT/$name.log" | sed 's/.*EPROBE //') · $(tail -1 "$OUT/$name.log")"
  if [ -s "$OUT/$name-procs.txt" ]; then
    echo "RESULT $name processes: $(wc -l < "$OUT/$name-procs.txt" | tr -d ' '), in host netns: $(grep -c 'host=YES' "$OUT/$name-procs.txt"), listening: $(awk '{for (i=1;i<=NF;i++) if ($i ~ /^tcp_listen=/) {split($i,a,"="); s+=a[2]}} END {print s+0}' "$OUT/$name-procs.txt"), interfaces: $(grep -oE 'ifaces=[^ ]*' "$OUT/$name-procs.txt" | sort -u | tr '\n' ' ')"
  else
    echo "RESULT $name processes: no PIDS line, see $name.log"
  fi
  grep -hE 'EPROBE (renderer gone|child process gone|load failed)|FATAL|sandbox' "$OUT/$name.log" | sort | uniq -c | head -5 | sed "s/^/RESULT $name event: /"
}

apparmor() { echo "RESULT apparmor_restrict_unprivileged_userns=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"; }

# Ubuntu 24.04 restricts unprivileged user namespaces with AppArmor by default. The Go apps pass with
# the default; Chromium's own sandbox needs a user namespace with capabilities, or the setuid
# chrome-sandbox helper (root-owned, mode 4755, which only an installer running as root can set up).
apparmor
run electron-1-default-apparmor-no-jail nojail "$OUT/electron/electron"
run electron-2-default-apparmor-jailed jail "$OUT/electron/electron"
rm -rf "$OUT/electron-suid"; cp -a "$OUT/electron" "$OUT/electron-suid"
sudo chown root:root "$OUT/electron-suid/chrome-sandbox" && sudo chmod 4755 "$OUT/electron-suid/chrome-sandbox"
run electron-3-default-apparmor-suid-sandbox-no-jail nojail "$OUT/electron-suid/electron"
run electron-4-default-apparmor-suid-sandbox-jailed jail "$OUT/electron-suid/electron"
sudo rm -rf "$OUT/electron-suid"
# What Ubuntu ships for Chrome and other Chromium apps: an AppArmor profile, installed as root, that
# lets this one executable create user namespaces while the global restriction stays on.
printf 'abi <abi/4.0>,\ninclude <tunables/global>\nprofile dr-electron-spike %s flags=(unconfined) {\n  userns,\n}\n' \
  "$OUT/electron/electron" | sudo tee /etc/apparmor.d/dr-electron-spike > /dev/null
if sudo apparmor_parser -r /etc/apparmor.d/dr-electron-spike; then
  echo "RESULT apparmor profile with userns loaded for $OUT/electron/electron"
  run electron-4b-default-apparmor-profile-no-jail nojail "$OUT/electron/electron"
  run electron-4c-default-apparmor-profile-jailed jail "$OUT/electron/electron"
  # In the product the jail is created by the Go app, so it would carry the same kind of profile.
  printf 'abi <abi/4.0>,\ninclude <tunables/global>\nprofile dr-ejail-spike %s flags=(unconfined) {\n  userns,\n}\n' \
    "$EPROBE_JAIL_BIN" | sudo tee /etc/apparmor.d/dr-ejail-spike > /dev/null
  if sudo apparmor_parser -r /etc/apparmor.d/dr-ejail-spike; then
    echo "RESULT apparmor profile with userns loaded for the jail launcher too"
    run electron-4d-default-apparmor-profiles-jailed jail "$OUT/electron/electron"
    sudo apparmor_parser -R /etc/apparmor.d/dr-ejail-spike; sudo rm -f /etc/apparmor.d/dr-ejail-spike
  fi
  sudo apparmor_parser -R /etc/apparmor.d/dr-electron-spike; sudo rm -f /etc/apparmor.d/dr-electron-spike
else
  echo "RESULT apparmor profile: load failed"
fi

sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 || true
apparmor
run electron-5-baseline-no-jail nojail "$OUT/electron/electron"
run electron-6-jailed jail "$OUT/electron/electron"
run electron-7-jailed-fused jail "$OUT/electron-fused/electron"

# The app as it would ship (electron-fuses/seal.mjs): packed into app.asar, OnlyLoadAppFromAsar on.
# Then two copies of it changed after install: the archive edited in place, and the archive replaced
# by a plain app folder. Both print HACKED instead of EPROBE if the changed code runs. Electron has
# no embedded asar integrity check on Linux, so the edited archive is expected to run here.
rm -rf "$OUT/electron-sealed"; cp -a "$OUT/electron" "$OUT/electron-sealed"
node "$HERE/electron-fuses/seal.mjs" "$OUT/electron-sealed/electron" "$OUT/electron/resources/app" || echo "RESULT seal: failed"
echo "RESULT electron sealed: unpacked $(du -sh "$OUT/electron-sealed" | cut -f1)"
run electron-8-jailed-sealed jail "$OUT/electron-sealed/electron"
rm -rf "$OUT/electron-edited"; cp -a "$OUT/electron-sealed" "$OUT/electron-edited"
node "$HERE/electron-fuses/seal.mjs" tamper "$OUT/electron-edited/resources/app.asar"
run electron-9-sealed-asar-edited nojail "$OUT/electron-edited/electron"
rm -rf "$OUT/electron-swapped"; cp -a "$OUT/electron-sealed" "$OUT/electron-swapped"
rm "$OUT/electron-swapped/resources/app.asar"; cp -r "$HERE/electron-probe" "$OUT/electron-swapped/resources/app"
sed -i 's/`EPROBE /`HACKED /' "$OUT/electron-swapped/resources/app/main.js"
run electron-10-sealed-asar-swapped-for-folder nojail "$OUT/electron-swapped/electron"
for n in electron-9-sealed-asar-edited electron-10-sealed-asar-swapped-for-folder; do
  echo "RESULT $n: changed code ran=$(grep -q HACKED "$OUT/$n.log" && echo YES || echo no) · $(grep -m1 -iE 'integrity|asar|FATAL|Error' "$OUT/$n.log" | cut -c1-200 | grep . || echo 'no error') · $(tail -1 "$OUT/$n.log")"
done

# Outside the jail, so a debugger port would be reachable from the host: the control is the unfused
# build with main.js's guard off, then the build as it would ship.
. "$HERE/electron-debug-checks.sh"
debug_checks control-unfused 1 "$OUT/electron/electron" "$OUT/electron/resources/app" "$OUT/electron/" xvfb-run -a
debug_checks fused 0 "$OUT/electron-fused/electron" "$OUT/electron-fused/resources/app" "$OUT/electron-fused/" xvfb-run -a
rm -rf "$OUT/electron" "$OUT/electron-fused" "$OUT/electron-sealed" "$OUT/electron-edited" "$OUT/electron-swapped" "$OUT/$EZIP"
