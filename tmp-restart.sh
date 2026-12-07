#!/bin/bash
S=/home/user/.warden-cr/run/warden.sock
for p in /proc/[0-9]*; do
  pid=${p#/proc/}
  c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null) || continue
  case "$c" in
    *".warden-cr/run/warden.sock"*) echo "stop $pid $c"; kill "$pid" 2>/dev/null ;;
  esac
done
sleep 4
for p in /proc/[0-9]*; do
  pid=${p#/proc/}
  c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null) || continue
  case "$c" in
    *".warden-cr/run/warden.sock"*) echo "kill9 $pid"; kill -9 "$pid" 2>/dev/null ;;
  esac
done
sleep 1
rm -f "$S" "$S.lock"
setsid -f bash -c 'exec /tmp/start-warden.sh' >> /home/user/warden-daemon.log 2>&1
sleep 10
echo "=== status ==="
/tmp/wgate/bin/python -m warden --socket "$S" status | head -20
echo "=== web ==="
setsid -f /tmp/wgate/bin/python -m warden --socket "$S" web --port 8765 >> /home/user/warden-web.log 2>&1
sleep 5
tail -3 /home/user/warden-web.log | sed 's/token=[^ ]*/token=<redacted>/'
echo "=== daemon log tail ==="
tail -3 /home/user/warden-daemon.log
