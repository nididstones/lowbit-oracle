#!/bin/bash
# Piggyback for existing 5-min watchdog check: no new schedule.
# Only runs if enabled.flag present (full scan authorized) and not done.
set -u; cd "$(dirname "$0")"
ROOT="$(pwd -P)"   # v8: detect OUR guardian/watchdog by absolute path, any directory name
[ -f private/enabled.flag ] || exit 0
[ -f private/done.flag ] && exit 0
ROOT_RE="$(printf '%s' "$ROOT" | sed 's/[][\\.*^$+?(){}|\/]/\\&/g')"
pgrep -f "${ROOT_RE}/(guardian\\.py|watchdog\\.sh)" >/dev/null && exit 0
mkdir -p private; chmod 700 private
# v7 log rotation (>10MB, keep 1 backup) before launch
for f in private/guardian.log private/watchdog.log; do
  if [ -f "$f" ] && [ "$(stat -c%s "$f" 2>/dev/null || echo 0)" -gt 10485760 ]; then
    mv -f "$f" "$f.1" 2>/dev/null || true
  fi
done
nohup nice -n 19 bash "$ROOT/watchdog.sh" >>private/watchdog.log 2>&1 &
echo restarted
