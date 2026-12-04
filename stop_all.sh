#!/usr/bin/env sh
cd "$(dirname "$0")"
for f in logs/supervisor.pid logs/monitor.pid logs/server.pid; do
  if [ -f "$f" ]; then
    kill "$(cat "$f")" 2>/dev/null && echo "stopped $(basename "$f")"
    rm -f "$f"
  fi
done
echo "[wifi-zero] detenido"
