#!/usr/bin/env sh
# Reinicia el proceso si se cayó. En un Pi es mejor systemd.
set -u
cd "$(dirname "$0")/.."
mkdir -p logs data
if [ -z "${WZ_SESSION_SECRET:-}" ] && [ -f "$HOME/.wifi-zero/session_secret" ]; then
  WZ_SESSION_SECRET="$(cat "$HOME/.wifi-zero/session_secret")"
  export WZ_SESSION_SECRET
fi
export WZ_HOME="$(pwd)"

need_restart() {
  if [ -f "$1" ] && kill -0 "$(cat "$1" 2>/dev/null)" 2>/dev/null; then
    return 1
  fi
  return 0
}

BIN="$(sh scripts/bin.sh)"
if [ -z "$BIN" ]; then
  echo "[watchdog] sin binario (cargo build --release)" >&2
  exit 1
fi

if need_restart logs/supervisor.pid; then
  rm -f logs/monitor.pid logs/server.pid
  nohup "$BIN" >> logs/server.log 2>&1 &
  echo $! > logs/supervisor.pid
  echo "[watchdog] supervisor reiniciado ($(cat logs/supervisor.pid))"
fi

LAST="logs/.backup_last"
if [ ! -f "$LAST" ] || [ $(( $(date +%s) - $(cat "$LAST") )) -ge 86400 ]; then
  if "$BIN" backup >/dev/null; then
    date +%s > "$LAST"
    echo "[watchdog] backup diario hecho"
  else
    echo "[watchdog] backup falló (¿falta data/wifi.db?)"
  fi
fi
echo "[watchdog] ciclo OK"
