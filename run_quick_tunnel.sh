#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cloudflared tunnel --url http://127.0.0.1:8443
