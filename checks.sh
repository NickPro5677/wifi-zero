#!/usr/bin/env sh
# Chequeos por terminal. El mismo resultado está en el panel → Sistema.
set -u
cd "$(dirname "$0")"
BIN="$(sh scripts/bin.sh)"
if [ -z "$BIN" ]; then
  echo "no hay binario; ejecuta cargo build --release" >&2
  exit 1
fi
export WZ_HOME="$(pwd)"
exec "$BIN" check
