#!/usr/bin/env bash
set -euo pipefail
export NETSKY_DASH_HOST="${NETSKY_DASH_HOST:-0.0.0.0}"
export NETSKY_DASH_PORT="${NETSKY_DASH_PORT:-5001}"
export NETSKY_DASH_DEBUG="${NETSKY_DASH_DEBUG:-0}"
python3 app.py
