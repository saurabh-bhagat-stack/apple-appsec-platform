#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v uv >/dev/null || { echo "uv is required"; exit 1; }
command -v node >/dev/null || { echo "Node.js is required"; exit 1; }
uv sync --extra dev
[ -f .env ] || cp .env.example .env
./doctor.sh
