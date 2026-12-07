#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ -f runtime/backend.pid ]; then p=$(cat runtime/backend.pid); kill "$p" 2>/dev/null || true; for i in {1..20}; do kill -0 "$p" 2>/dev/null || break; sleep .1; done; kill -9 "$p" 2>/dev/null || true; rm -f runtime/backend.pid; fi
