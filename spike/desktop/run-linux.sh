#!/usr/bin/env bash
# BONY-3613 spike evidence on Linux: run under Xvfb and print RESULT lines.
# Usage: run-linux.sh <binary> <plan.json> <out-dir>
set -u
BIN=$(realpath "$1"); PLAN=$(realpath "$2"); OUT=$3
mkdir -p "$OUT"

selftest() { # <name> [VAR=value ...]
  local name=$1; shift
  env "$@" DR_SPIKE_SELFTEST="$PLAN" DR_SPIKE_NO_CSP=1 timeout 150 xvfb-run -a "$BIN" > "$OUT/$name.log" 2>&1
  echo "exit=$?" >> "$OUT/$name.log"
  echo "RESULT $name: $(grep -m1 -oE 'network isolation verified|refusing to start: .*|cannot create network namespace.*|SPIKE BASELINE' "$OUT/$name.log")"
  echo "RESULT $name report: $(grep -m1 -oE 'selftest report: .*' "$OUT/$name.log" | grep -oE '"(success|externalFetch|disallowedPath|status|sharesCounted|threshold|error)":("([^"\\]|\\.)*"|[a-z]+)' | tr '\n' ' ')"
  echo "RESULT $name $(tail -1 "$OUT/$name.log")"
}

echo "RESULT apparmor_restrict_unprivileged_userns=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
selftest 1-default-sysctl
sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 || true
selftest 2-jail-userns-allowed
selftest 3-baseline-no-jail DR_SPIKE_BASELINE=1
selftest 4-control-jail-bypassed-must-refuse DR_DESKTOP_NETJAIL=1

# Process tree, namespaces and listeners while the app idles.
xvfb-run -a "$BIN" > "$OUT/5-idle.log" 2>&1 &
TOP=$!
sleep 20
NAME=$(basename "$BIN" | cut -c1-15) # comm is truncated to 15 chars
desc() { for c in $(awk -v p="$1" '$4==p{print $1}' /proc/[0-9]*/stat 2>/dev/null); do echo "$c"; desc "$c"; done; }
for p in $(desc $TOP); do
  [ -r /proc/$p/comm ] || continue
  c=$(cat /proc/$p/comm)
  case "$c" in "$NAME"|WebKit*) ;; *) continue;; esac
  if [ "$(readlink /proc/$p/ns/net)" = "$(readlink /proc/self/ns/net)" ]; then
    # The launcher only waits for the jailed child; /proc/<pid>/net here is the host's whole table.
    echo "RESULT proc $c launcher in host netns, socket fds (any type): $(ls -l /proc/$p/fd 2>/dev/null | grep -c 'socket:')"
    continue
  fi
  echo "RESULT proc $c net=$(readlink /proc/$p/ns/net) tcp_listen=$(awk 'FNR>1 && $4=="0A"' /proc/$p/net/tcp /proc/$p/net/tcp6 | wc -l) udp=$(awk 'FNR>1' /proc/$p/net/udp /proc/$p/net/udp6 | wc -l) ifaces=$(awk -F: 'NR>2{gsub(/ /,"",$1); printf "%s,", $1}' /proc/$p/net/dev)"
done
kill $TOP 2>/dev/null; wait $TOP 2>/dev/null
