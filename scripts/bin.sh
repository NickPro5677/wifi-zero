#!/usr/bin/env sh
# Resuelve el binario: release, debug, o uno ya instalado en el PATH.
cd "$(dirname "$0")/.." 2>/dev/null || true
if [ -n "${WZ_BIN:-}" ] && [ -x "$WZ_BIN" ]; then
  echo "$WZ_BIN"
elif [ -x ./target/release/wifi-zero ]; then
  echo ./target/release/wifi-zero
elif [ -x ./target/debug/wifi-zero ]; then
  echo ./target/debug/wifi-zero
elif command -v wifi-zero >/dev/null 2>&1; then
  command -v wifi-zero
else
  echo ""
fi
