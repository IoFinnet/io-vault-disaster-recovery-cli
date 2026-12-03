#!/usr/bin/env bash
# BONY-3613 spike: Electron on Linux inside the same jail as dr-desktop (internal/netjail: a new user
# and network namespace with only loopback), plus a baseline without the jail. For each run: did the
# page render, did fetch() from the page and a TCP connect from the main process reach the internet,
# and is every Electron process in the jail's network namespace. Prints RESULT lines.
# Usage: run-linux-electron.sh <out-dir>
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

# Ubuntu 24.04 restricts unprivileged user namespaces by default; dr-desktop needs them too (run 2 of
# run-linux.sh), and so does Chromium's own sandbox.
echo "RESULT apparmor_restrict_unprivileged_userns=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 || true
HOSTNS=$(readlink /proc/self/ns/net)

# run <name> <jail|nojail>: Xvfb stays outside, Electron runs inside the jail and reaches the display
# through the X socket file, as dr-desktop does.
run() {
  local name=$1 mode=$2 jail=()
  [ "$mode" = jail ] && jail=(unshare --user --map-user="$(id -u)" --map-group="$(id -g)" --net --)
  xvfb-run -a "${jail[@]}" "$OUT/electron/electron" > "$OUT/$name.log" 2>&1 &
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

run electron-1-baseline-no-jail nojail
run electron-2-jailed jail
rm -rf "$OUT/electron" "$OUT/$EZIP"
