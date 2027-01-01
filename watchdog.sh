#!/bin/bash
# Auto-restart capped scan until done; checkpoint resumes per track. Private logs.
set -u; cd "$(dirname "$0")"; ROOT="$(pwd -P)"; mkdir -p private; chmod 700 private
rotate() { # v7: >10MB -> keep 1 backup; checkpoint untouched
  for f in private/guardian.log private/watchdog.log; do
    if [ -f "$f" ] && [ "$(stat -c%s "$f" 2>/dev/null || echo 0)" -gt 10485760 ]; then
      mv -f "$f" "$f.1" 2>/dev/null || true
    fi
  done
}
exec 9>private/watchdog.lock; flock -n 9 || exit 0
while [ ! -f private/done.flag ] && [ -f private/enabled.flag ]; do
  rotate
  nice -n 19 python3 "$ROOT/guardian.py" "$@" >>private/guardian.log 2>&1
  [ -f private/done.flag ] && break
  [ -f private/enabled.flag ] || break
  sleep 30
done
