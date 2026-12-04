#!/usr/bin/env sh
# Arranca el cerebro (panel + monitor). El teléfono solo abre la PWA.
set -e
cd "$(dirname "$0")"
BD="$(pwd)"
log() { echo "[wifi-zero] $*"; }

[ -f logs/supervisor.pid ] && kill "$(cat logs/supervisor.pid)" 2>/dev/null || true
[ -f logs/monitor.pid ] && kill "$(cat logs/monitor.pid)" 2>/dev/null || true
[ -f logs/server.pid ] && kill "$(cat logs/server.pid)" 2>/dev/null || true
sleep 1

mkdir -p logs data
if [ -z "${WZ_SESSION_SECRET:-}" ] && [ -f "$HOME/.wifi-zero/session_secret" ]; then
  WZ_SESSION_SECRET="$(cat "$HOME/.wifi-zero/session_secret")"
  export WZ_SESSION_SECRET
fi
export WZ_HOME="$BD"

BIN="$(sh scripts/bin.sh)"
if [ -z "$BIN" ]; then
  log "compilando (cargo build --release)…"
  cargo build --release
  BIN="./target/release/wifi-zero"
fi

nohup "$BIN" >> logs/server.log 2>&1 &
echo $! > logs/supervisor.pid
log "supervisor pid $(cat logs/supervisor.pid) ($BIN)"
log "panel: http://127.0.0.1:8788  (en Pi + PWA usa la IP LAN tras /setup con bind 0.0.0.0)"

sleep 2
for i in 1 2 3 4 5; do
  if curl -s -m 3 -X POST http://127.0.0.1:8788/api/scan >/dev/null 2>&1; then
    log "escaneo inicial lanzado"
    break
  fi
  sleep 2
done
log "listo — abre el panel desde el teléfono e instala la PWA"
