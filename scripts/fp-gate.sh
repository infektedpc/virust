#!/bin/sh
# Benign-corpus false-positive gate. Absolute counts, no percentages
# without a base. Fails if any benign file scores >=45 (likely-malicious)
# or suspicious (>=20) count exceeds MAX_SUSPICIOUS (default 10).
# Usage: scripts/fp-gate.sh [dir...]   (default: /usr/bin /usr/sbin /bin)
set -eu
BIN="${VIRUST_BIN:-./dist/virust-full}"
MAX_SUSPICIOUS="${MAX_SUSPICIOUS:-10}"
if [ "$#" -eq 0 ]; then set -- /usr/bin /usr/sbin /bin; fi
total=$(find "$@" -type f 2>/dev/null | wc -l)
out=$("$BIN" scan "$@" --jobs 4 --min-score 20 --json 2>/dev/null || true)
suspicious=$(printf '%s\n' "$out" | grep -c '"score":' || true)
likely=$(printf '%s\n' "$out" | grep -o '"score":[0-9]*' | awk -F: '$2>=45' | wc -l)
echo "corpus: $total files in $*"
echo "suspicious >=20: $suspicious / $total (gate max $MAX_SUSPICIOUS)"
echo "likely-malicious >=45: $likely / $total (gate max 0)"
printf '%s\n' "$out" | head -20
if [ "$likely" -gt 0 ] || [ "$suspicious" -gt "$MAX_SUSPICIOUS" ]; then
  echo "FP GATE: FAIL"; exit 1
fi
echo "FP GATE: PASS"
