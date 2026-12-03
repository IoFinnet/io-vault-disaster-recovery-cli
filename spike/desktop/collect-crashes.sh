#!/usr/bin/env bash
# BONY-3613 spike: copy the macOS crash reports written since <marker> (WebKit's XPC helpers report
# under the user's DiagnosticReports) into <out-dir>/crash and print a RESULT summary of each.
# Usage: collect-crashes.sh <marker-file> <out-dir>
set -u
MARK=$1; OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
sleep 5 # ReportCrash writes the report a moment after the process dies
mkdir -p "$OUT/crash"
find "$HOME/Library/Logs/DiagnosticReports" /Library/Logs/DiagnosticReports -maxdepth 2 -type f \
  -name '*.ips' -newer "$MARK" 2>/dev/null | while read -r f; do cp "$f" "$OUT/crash/"; done
N=$(find "$OUT/crash" -name '*.ips' | wc -l | tr -d ' ')
echo "RESULT crash reports since start: $N ($(find "$OUT/crash" -name '*.ips' -exec basename {} \; | sed 's/-[0-9-]*\.ips$//' | sort | uniq -c | tr -s ' ' | tr '\n' ';'))"
[ "$N" -gt 0 ] && python3 -I "$HERE/ips-summary.py" "$OUT"/crash/*WebKit*.ips 2>/dev/null
exit 0
