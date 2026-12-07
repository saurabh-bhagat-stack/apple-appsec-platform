# Apple AppSec Platform

Local-first Apple application security assessment platform for iOS and macOS. Qwen via Ollama is the pentester reasoning layer; FastAPI persists missions and evidence; the web UI provides scope confirmation and live activity.

## Run

```bash
./setup.sh
./start.sh
```

Open <http://127.0.0.1:8765>. Stop with `./stop.sh`; test with `./test.sh`.

## Current implementation

Working vertical slice: system health, Ollama discovery, assessment creation, artifact upload/hash/storage, passive URL discovery, mandatory scope confirmation, SSE mission events, direct/Burp-aware HTTP evidence capture, SQLite state and browser UI. The remaining analyzers and full Qwen/LangGraph loop are tracked in `IMPLEMENTATION_STATUS.md` and `NEXT_STEPS.md`.
