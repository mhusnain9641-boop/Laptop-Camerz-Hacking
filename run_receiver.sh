#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
RWS_NETWORK_MODE=lan python3 server/app.py
