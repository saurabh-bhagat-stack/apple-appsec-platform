#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p runtime
if [ -f runtime/backend.pid ] && kill -0 "$(cat runtime/backend.pid)" 2>/dev/null; then echo "Already running"; exit 0; fi
source .venv/bin/activate
nohup uvicorn backend.app.main:app --host 127.0.0.1 --port 8765 >runtime/backend.log 2>&1 & echo $! >runtime/backend.pid
sleep 2
curl -fsS http://127.0.0.1:8765/api/system/health >/dev/null
echo "Apple AppSec Platform: http://127.0.0.1:8765"
command -v open >/dev/null && open http://127.0.0.1:8765 || true
