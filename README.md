# Apple AppSec Platform

A local-first application security assessment platform for **iOS and macOS** software. It ingests an
Apple artifact (IPA / PKG / DMG / app bundle) or a set of URL targets, runs a static analysis battery,
turns the evidence into **falsifiable candidate hypotheses**, and drives an autonomous loop — a local
Qwen model via Ollama — that tries to validate each candidate against six evidence gates before anything
is ever called a finding. FastAPI + SQLite persist the mission and its evidence; a static web UI handles
scope confirmation, live activity, checkpoints and reports.

It is built to be **public-safe**: the code carries no customer data, assessment artifacts and evidence
stay on the operator's machine under `APPLE_APPSEC_DATA`, and secrets are vaulted behind opaque handles
and redacted from summaries and the event stream. Use it only against software you are authorized to test.

## Why it exists

LLM-driven testers hallucinate vulnerabilities. This platform is designed to resist that: a candidate
becomes a **finding only if it passes all six validation gates**, and the human stays in control of
anything with real-world consequences (scope confirmation up front, capability profiles that gate
side-effecting tools, and human checkpoints for anything the agent cannot safely do alone — which, for
Apple work, is usually the device/runtime capture step).

## The six validation gates

Every open hypothesis is continuously re-evaluated (`validation.py`). It is promoted to `validated`
(and correlated into a finding) only when all of these hold:

1. **reproducible_poc** — reproduction steps recorded
2. **protocol_evidence** — request/response or before/after evidence captured
3. **impact_verified** — concrete, demonstrated impact
4. **in_scope** — a confirmed active target, or an authorized artifact (scope confirmed)
5. **real_vulnerability** — a realistic attacker path
6. **client_reproducible** — independent reproduction criteria

Missing any gate leaves it `needs_work`; `expected_behavior` / `disproven` / out-of-scope mark it `rejected`.

## Pipeline

```
ingest artifact / targets
      │
      ├─ passive recon ............... discover URL targets from the build
      ├─ deep static battery ......... full Apple analyzer suite (below)
      │        └─ static_hypotheses.derive → CANDIDATE hypotheses + coverage touches
      │
   scope confirmation (human gate) ... authorize targets and/or the artifact; pick a capability profile
      │
   autonomous loop (agent_runtime + graph_runtime)
      ├─ works each confirmed URL target
      ├─ works each open static candidate (produces the required_evidence its gates still need)
      ├─ budget-enforced, repeat-guarded, scope-enforced
      └─ human checkpoint when a device / runtime / human step is required
               └─ upload the captured evidence → resume → validation continues
      │
   6-gate validation → findings → coverage → PDF report
```

### Deep static battery (`engine.deep_static_analysis`)

ATS (`NSAllowsArbitraryLoads`, web-content/media/local-networking, insecure exception domains, TLS-version
downgrades), insecure Sparkle updaters (HTTP feed / missing signing key), installer-script risk
(`preinstall`/`postinstall` network-download / sudo / unsafe-tmp), launch/persistence plists, world/group
writable paths, insecure local storage and SQLite inventory, privacy manifest + usage descriptions, Hermes
(React Native) bytecode detection, **over-broad entitlements** (wildcard keychain-access-groups /
associated-domains, `get-task-allow`), **embedded secret material** (AKIA / AIza / Slack / Stripe / GitHub
/ PRIVATE KEY blocks), and **custom URL schemes**. Host-tool-dependent checks (codesign, hdiutil, pkgutil,
otool) degrade to a *blocked* limitation off-macOS rather than failing.

Everything the battery derives is a **lead**, emitted `discovered` with a provisional severity and a
`required_evidence` list — never a finding on its own.

### Device / runtime tools

SSH jailbreak profiling, iOS container location and filesystem manifests, Keychain DB/WAL/SHM snapshot
inspection, and filesystem snapshot diffing are registered tools. They typically require an authorized
device, so the loop raises a **checkpoint**; a human captures the evidence and uploads it, and the run
resumes with that evidence attached to the hypothesis.

## Capability profiles & budgets

A profile (e.g. `internal_disposable_uat`) gates which **side-effect classes** are allowed
(`read_only` / `idempotent_mutation` / `non_idempotent_mutation` / `external_effect`); anything beyond the
profile forces a checkpoint. Each run tracks a per-assessment **budget** (`budgets.py`: tool attempts,
network requests, model turns/failures, no-progress turns) that is persisted on the graph state, restored
on resume, and halts the run when any limit is reached.

## Requirements

| What | Why | Needed for |
|------|-----|-----------|
| **macOS** (Apple Silicon or Intel) | native analyzers shell out to `codesign`, `otool`, `pkgutil`, `hdiutil`, `xar`, `security` | the full static battery (checks that need these degrade to a `blocked` limitation off-macOS rather than failing) |
| **Python 3.12+** | backend runtime | everything |
| **[uv](https://docs.astral.sh/uv/)** | dependency + virtualenv manager | everything |
| **[Ollama](https://ollama.com) + a Qwen model** | drives the autonomous decision loop | *running* an assessment. The static battery, 6-gate validation and PDF reports run fully offline — only the loop needs a model. |
| Xcode Command Line Tools | provides `codesign` / `otool` / `pkgutil` / `hdiutil` | the full static battery on macOS |
| Burp Suite Pro *(optional)* | MCP bridge for active HTTP testing | the `authorized_external_mcp` profile |
| Jailbroken iPhone + Frida *(optional)* | on-device runtime capture | the `authorized_device_runtime` profile |

## Install everything

```bash
# 1. uv — the dependency / virtualenv manager (macOS/Linux)
curl -LsSf https://astral.sh/uv/install.sh | sh
```

```bash
# 2. Xcode command-line tools — the native analyzers (codesign/otool/pkgutil/hdiutil)
xcode-select --install
```

```bash
# 3. Ollama + a Qwen model — only needed to RUN assessments
brew install ollama            # or download from https://ollama.com
ollama serve &                 # start the daemon (skip if the Ollama app is running)
ollama pull qwen3:14b          # any Qwen3 model works; you pick it in the UI under "Models"
```

```bash
# 4. Clone and set up the platform
git clone https://github.com/saurabh-bhagat-stack/apple-appsec-platform.git
cd apple-appsec-platform
./setup.sh                     # uv sync --extra dev, copies .env.example -> .env, runs ./doctor.sh
```

`./setup.sh` installs the pinned dependencies into `.venv`, creates your `.env`, and then `./doctor.sh`
prints a PASS / WARN / FAIL preflight (python, uv, git, sqlite3, ssh/scp; the macOS native tools; whether
Ollama is reachable). `WARN`s are fine — they just tell you which checks can't run in your environment.

> Prefer `make`? `make setup`, `make start`, `make stop`, `make test` wrap the same scripts.

### Choosing the decision model

The app lists whatever models your Ollama exposes (via `/api/tags`) under the **Models** tab; you select
one per assessment, or set a default. The built-in fallback default id is **`qwen3-14b:40k`** — a
Qwen3-14B tag with a 40k-token context window. To create that exact tag (so runs work without hand-picking
a model) from any Qwen3-14B base:

```bash
printf 'FROM qwen3:14b\nPARAMETER num_ctx 40960\n' > Modelfile
ollama create qwen3-14b:40k -f Modelfile
```

Otherwise just `ollama pull` any Qwen3 model and select it in the UI. Providers: **Ollama** (fully wired,
runs execute through it) and **MLX** (Apple-Silicon models; listed only until its inference adapter is
wired, shown honestly as not-runnable).

## Run

```bash
./start.sh     # launch the API + UI on http://127.0.0.1:8765 (pid in runtime/backend.pid)
```

```bash
./stop.sh      # stop the server
```

`start.sh` boots the server, waits for `GET /api/system/health` to go green, and opens
<http://127.0.0.1:8765> in your browser — then follow **Using it** below. Logs stream to
`runtime/backend.log`.

Configuration lives in `.env` (copied from `.env.example` during setup):

- `OLLAMA_URL` — Ollama endpoint, default `http://127.0.0.1:11434`
- `APPLE_APPSEC_DATA` — where assessments, evidence and the SQLite DB live. `.env.example` sets it to
  `~/Library/Application Support/AppleAppSec`; if you unset it entirely it falls back to `./data` next to
  the app. Either location is **git-ignored** and never leaves your machine.

**External tools (MCP).** Register MCP servers under **Connectors** (e.g. Burp Suite Pro's built-in MCP
at `http://127.0.0.1:9877/mcp`); the client auto-detects standard vs Burp's stateless dialect. The agent
can then invoke their tools via the gated `mcp_call` bridge (tokens stay in the vault, resolved
server-side). This is **opt-in per engagement** via the capability profile: `authorized_external_mcp`
(Burp etc.), `authorized_device_runtime` (on-device Frida), or `authorized_full_runtime` (both). For
device traffic capture, set the device's HTTP proxy to the host's Burp listener (`*:8083`) and trust the
Burp CA; the Frida `ssl_unpin` recipe handles pinning.

## Using it

Open <http://127.0.0.1:8765>:

1. **New Assessment** — name, environment, model, transport (direct or Burp proxy).
2. **Upload** an artifact, then **Quick Passive** (URL discovery) and/or **Deep Static Analysis**.
3. **Scope** tab — authorize targets for active testing, or (for a pure artifact) just confirm scope to
   authorize static assessment. Pick a capability profile.
4. **Run Qwen Assessment** — the autonomous loop runs targets and static candidates.
5. **Checkpoints** tab — when the agent needs a device/runtime capture it pauses; upload the captured
   evidence and resume.
6. **Hypotheses / Findings / Coverage / Budget / Evidence / Audit** tabs track progress; **Generate
   Report** downloads the full PDF.

## API surface

FastAPI under `/api` (80 endpoints, split into nine domain routers under `backend/app/routes/`). Key
groups: assessments CRUD; `artifacts` (upload); `passive-analysis` / `deep-passive-analysis`; `targets` +
`scope`; `agent-run` / `runs` (+ `resume` / `cancel`); `hypotheses` / `findings` / `coverage` / `evidence`
/ `audit`; `checkpoints` (+ `checkpoints/{id}/evidence`); `budgets`; `events` (SSE); `full-report`; plus
the 44-tool registered catalog and individual tool endpoints (http-probe, cors-check, tls-certificate,
parameter-probe, importers, Hermes toolchain, etc.).

## Layout

- `backend/app/main.py` — thin app assembly: FastAPI setup, config, the MCP / preflight / device service
  helpers, and router wiring (~495 lines; the former 1,775-line god-module was decomposed into the modules
  below)
- `backend/app/db.py` — SQLite connection, schema and migrations
- `backend/app/schemas.py` — Pydantic request bodies
- `backend/app/routes/` — the 80 endpoints, in nine domain routers (`system`, `assessments`, `device`,
  `mcp`, `tools`, `checkpoints`, `results`, `probes`, `runs`)
- `backend/app/orchestrator.py` — the autonomous loop: stage workers, mode/pipeline gates, agent loop
- `backend/app/register_tools.py` — the built-in tool catalog (`register_all`): the one place every tool
  is declared
- `backend/app/engine.py` — artifact analysis + `OllamaPentester` (model decisions)
- `backend/app/agent_runtime.py`, `graph_runtime.py` — decision step, phase FSM, budgets
- `backend/app/validation.py`, `findings.py`, `coverage.py` — gates, correlation, MASVS/API coverage
- `backend/app/static_hypotheses.py` — static evidence → candidate hypotheses
- analyzer modules — `apple_tools`, `package_analysis`, `macos`, `privacy`, `update_analysis`, `hermes`,
  `local_checks`, `entitlements`, `secret_scan`, `tls_cors`, `api_testing`, `device`, `keychain`, …
- `backend/app/tool_registry.py`, `tool_executor.py`, `capabilities.py` — tool surface + side-effect gating
- `backend/app/secrets.py`, `redaction.py` — secret vault + output redaction
- `backend/app/reporting_v2.py` — the full PDF report
- `frontend/` — static single-page UI

## Testing

```bash
uv run pytest -q     # the full suite (217 tests)
```

The suite includes `tests/test_e2e_pipeline.py`, which drives a synthetic IPA through the entire
production path — ingest → deep static battery → candidates + coverage → scope → autonomous loop (model
stubbed) → 6-gate validation → finding → PDF report. Only the model is stubbed; every other stage is the
real code path.

`./test.sh` runs the same suite and then a pre-publish secret-hygiene scan (`scripts/repo_hygiene.py`).
The scan only inspects **git-tracked** files, so your local `./data` assessments (real IPAs and the keys
found inside analyzed apps) are never flagged — that directory is git-ignored. A line that must legitimately
carry a secret-shaped value, such as a synthetic test token, opts out with an inline `hygiene:allow` marker.

## Status & limitations

The full evidence-gated workflow — ingest, static battery, candidate derivation, scope gate, autonomous
loop for targets and static candidates, budgets, checkpoints, validation, findings and report — is built
and tested. What remains is inherently **target-environment execution**: native Apple tooling, a real
Ollama/Qwen model, an interactive jailbroken iPhone for root/Keychain capture, exact Hermes bytecode
toolchains, and real package lifecycle states. The platform surfaces those as `blocked` limitations or
human checkpoints rather than guessing — by design.
