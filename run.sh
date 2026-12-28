#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# 1) Install dependencies (best-effort). You can skip with SKIP_DEPS=1
if [[ "${SKIP_DEPS:-0}" != "1" ]]; then
  if [[ -x "./scripts/install_deps.sh" ]]; then
    ./scripts/install_deps.sh
  elif [[ -f "./scripts/install_deps.sh" ]]; then
    chmod +x ./scripts/install_deps.sh
    ./scripts/install_deps.sh
  else
    echo "[run.sh] scripts/install_deps.sh non trovato: salto installazione dipendenze." >&2
  fi
fi

# 2) Build
make

# 3) Run
BIN="./netskymonitor"
if [[ ! -x "$BIN" ]]; then
  echo "[run.sh] Binario non trovato: $BIN" >&2
  exit 1
fi

# If user didn't pass --mmdb, warn if default DB is missing.
if [[ "$*" != *"--mmdb"* ]] && [[ ! -f "./GeoLite2-City.mmdb" ]]; then
  echo "[run.sh] Nota: GeoLite2-City.mmdb non trovato in questa cartella." >&2
  echo "[run.sh]      Puoi passarlo con: --mmdb /percorso/GeoLite2-City.mmdb" >&2
fi

# Capture requires root/caps.
if [[ "${EUID:-$(id -u)}" -ne 0 ]] && [[ "${NO_SUDO:-0}" != "1" ]]; then
  echo "[run.sh] Avvio con sudo (necessario per libpcap). Imposta NO_SUDO=1 per disabilitare." >&2
  exec sudo "$BIN" "$@"
else
  exec "$BIN" "$@"
fi
