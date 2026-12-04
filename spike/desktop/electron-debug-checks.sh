# BONY-3613 spike: sourced by the Linux and macOS Electron runners (needs $OUT). Tries the ways to
# run other code in, or attach a debugger to, a shipped Electron app:
#   run-as-node            ELECTRON_RUN_AS_NODE=1 runs a script instead of the app (fuse RunAsNode)
#   node-options           NODE_OPTIONS=--require preloads a script (fuse EnableNodeOptionsEnvironmentVariable)
#   inspect                --inspect opens a Node debugger port (fuse EnableNodeCliInspectArguments)
#   remote-debugging-port  --remote-debugging-port opens the DevTools port (no fuse; main.js refuses it)
# and prints for each: hole (the script ran), listening (a debugger port accepted a connection on
# 127.0.0.1), refused (main.js refused the switch).

# debug_checks <label> <allow 0|1> <electron executable> <app dir> <kill pattern> [launcher...]
# allow=1 turns main.js's guard off, for the control run on the unfused build.
debug_checks() {
  local label=$1 allow=$2 exe=$3 appdir=$4 pattern=$5; shift 5
  local c log port p t listening
  for c in run-as-node node-options inspect remote-debugging-port; do
    log="$OUT/debug-$label-$c.log"; port=""
    case $c in
      run-as-node) env ELECTRON_RUN_AS_NODE=1 EPROBE_ALLOW_DEBUG="$allow" "$@" "$exe" "$appdir/hole.js" > "$log" 2>&1 & ;;
      node-options) env NODE_OPTIONS="--require $appdir/hole.js" EPROBE_ALLOW_DEBUG="$allow" "$@" "$exe" > "$log" 2>&1 & ;;
      inspect) port=9229; env EPROBE_ALLOW_DEBUG="$allow" "$@" "$exe" --inspect=127.0.0.1:9229 > "$log" 2>&1 & ;;
      remote-debugging-port) port=9222; env EPROBE_ALLOW_DEBUG="$allow" "$@" "$exe" --remote-debugging-port=9222 > "$log" 2>&1 & ;;
    esac
    p=$! t=0 listening=n/a
    [ -n "$port" ] && listening=no
    while kill -0 $p 2>/dev/null && [ $t -lt 25 ]; do
      sleep 1; t=$((t + 1))
      [ "$listening" = no ] && nc -z -w 1 127.0.0.1 "$port" 2>/dev/null && listening=yes
    done
    kill $p 2>/dev/null; pkill -f "$pattern" 2>/dev/null; wait $p 2>/dev/null; sleep 1
    echo "RESULT debug $label $c: hole=$(grep -q 'EPROBE HOLE' "$log" && echo YES || echo no)" \
      "listening=$listening refused=$(grep -q 'EPROBE refused' "$log" && echo yes || echo no)" \
      "message=$(grep -m1 -oE '(Debugger|DevTools) listening on [^ ]*' "$log" | tr ' ' _ | grep . || echo none)"
  done
}
