#!/usr/bin/env sh
# Copia WAL-safe de la base. Equivale a `wifi-zero backup` y a POST /api/backup.
cd "$(dirname "$0")/.."
BIN="$(sh scripts/bin.sh)"
if [ -z "$BIN" ]; then
  echo "no hay binario; ejecuta cargo build --release" >&2
  exit 1
fi
export WZ_HOME="$(pwd)"
"$BIN" backup
