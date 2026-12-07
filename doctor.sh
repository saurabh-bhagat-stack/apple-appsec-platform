#!/usr/bin/env bash
set -u
fail=0
for x in python3 node npm uv git sqlite3 ssh scp; do if command -v "$x" >/dev/null; then echo "[PASS] $x: $(command -v "$x")"; else echo "[FAIL] $x"; fail=1; fi; done
for x in codesign otool security xcrun pkgutil hdiutil xar; do if command -v "$x" >/dev/null; then echo "[PASS] $x"; else echo "[WARN] $x missing (required on macOS for full analysis)"; fi; done
if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then echo "[PASS] Ollama"; else echo "[WARN] Ollama unavailable"; fi
exit "$fail"
