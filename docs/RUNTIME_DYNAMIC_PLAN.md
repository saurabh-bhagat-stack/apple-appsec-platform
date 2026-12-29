# Runtime & Dynamic Testing — Design & Build Plan

Goal: extend the platform from "agentic static + API-dynamic with human checkpoints" into an
agent that **drives a real target** — a connected jailbroken iPhone, or a macOS thick-client running
locally — through static → system → runtime → dynamic, autonomously, on a local model, and produces a
validated report. Target UX: upload a macOS build and it pentests it; or connect the iPhone and tell the
root orchestrator "test this app" and it runs end to end.

## Non-negotiable principles

1. **Fail loud, never fake.** Every external dependency (device, Frida, traffic engines, tooling, model)
   is checked before use. If something is missing or mismatched, the agent shows a specific, actionable
   message and **refuses** the phase that depends on it — it never pretends to test. This is Phase 0.
2. **Evidence-gated, always.** Runtime/dynamic evidence must satisfy the same 6 validation gates. A Frida
   hook result or a captured flow is evidence; nothing becomes a finding without passing the gates.
3. **Evolution, not rewrite.** The existing auto-raised checkpoints are the seam: when a device session is
   available, the step that currently raises a checkpoint instead executes a live tool; when it is not,
   it falls back to a checkpoint. The loop, gates, profiles, vault, coverage and report are reused.
4. **Secrets stay secret.** Device SSH credentials live only in the secret vault as `SECRET-*` handles,
   resolved at execution time, redacted from events/reports. Never in the repo, logs, report, or memory.
5. **Scope & safety.** Only the user-authorized device and the user's own apps. A capability profile gates
   side-effect classes; destructive on-device actions are confirmed; traffic/exfil to third parties is not
   performed. The device is treated as disposable UAT.

## Architecture

```
Root Orchestrator  (NL objective: "test this app")
  └─ phase FSM, session lifecycle, refuses blocked phases
     PREFLIGHT → STATIC → SCOPE(gate) → SYSTEM → RUNTIME(iOS | macOS) → DYNAMIC(mitm + Burp) → CORRELATE → REPORT
        │                                   │            │                    │
        │                                   │            │                    └ captured flows + active-scan issues → candidates/evidence
        │                                   │            └ Frida/SSH/local instrumentation → evidence that satisfies the gates
        │                                   └ install/persistence/system state (device or Mac)
        └ the existing evidence-gated loop is the WORKER for each phase, given a phase-specific tool subset
```

The worker is today's loop (`agent_loop_core`): budgeted, repeat-guarded, scope-enforced, 6-gate
validated. Each phase hands it a different tool subset and context; the orchestrator sequences phases and
owns device/app session lifecycle.

---

## Phase 0 — Environment Readiness (Preflight)  **[build first]**

A single readiness pass, re-runnable, surfaced as a panel and as `GET /api/assessments/{aid}/preflight`
(plus a global `/api/readiness` for host-level checks). It produces per-check `{status, detail, fix}` where
status ∈ `ok | warning | blocked`, and an overall **readiness level**:

- **FULL** — device + Frida + app + a traffic engine all ready → full runtime/dynamic allowed.
- **PARTIAL** — static + network/API only (e.g. no device, or Frida mismatch) → runtime phases refused
  with the reason; static/API still run.
- **BLOCKED** — can't even do the requested work (e.g. device-only objective but device unreachable).

### Checks (in order), each with an actionable message on failure

**A. Device reachability & SSH auth**
- TCP/SSH handshake to the device host (short timeout). Fail → `"Device not reachable at <host>. Check it
  is on the same network or that USB forwarding (iproxy) is running, and that the IP/port is correct."`
- SSH auth with the vaulted user+secret (`mobile` or `root`). Fail → `"SSH auth failed for <user>@<host>.
  Verify the credential and that OpenSSH is installed on the device (Sileo/Cydia)."`

**B. Frida presence + version lock-step (host AND device)**
- Host: `frida --version` from the platform venv. Missing → `"Frida host tools not installed in the
  platform environment."`
- Device: `frida-ps -U` (or SSH-detect `frida-server`). Missing → `"frida-server not found/running on the
  device. Install and start it (Sileo: Frida), or enable auto-provision."`
- **Versions must match exactly** (Frida requires it). Mismatch → `"Frida host <x> ≠ device <y>. They must
  match — update frida-server to <x> or host tools to <y>."` Blocks runtime.

**C. Target app present on device**
- `frida-ps -Uai` / container enumeration for the bundle ID. Not found → `"Target app <bundle> is not
  installed on the device. Install it, or pick from the installed apps below: …"`. Blocks on-device runtime
  (static from an uploaded build still allowed).

**D. Traffic engines (both)**
- mitmproxy: `mitmdump --version` present and the chosen port free; CA material available. Fail →
  `"mitmdump not installed / port <p> busy."`
- Burp Pro MCP: reachable at its configured endpoint. Fail → `"Burp not reachable; start Burp Suite Pro
  with the MCP extension on <endpoint>."` **Non-blocking if mitmproxy is available** (degrade, report it).

**E. Host Apple tooling** — fold in the existing `/system/health` (codesign, otool, pkgutil, hdiutil, xar,
security, sqlite3, ssh). Missing tools degrade specific checks to `warning`, not a hard block.

**F. Local model** — Ollama reachable AND the assessment's model is pulled. Missing model →
`"Model <name> not pulled in Ollama (ollama pull <name>)."`

The orchestrator refuses to enter a phase whose dependencies are `blocked`, and states exactly why. No
phase ever runs on assumed state.

---

## Data-model additions

- `devices` — `id, assessment_id, host, ssh_user, secret_handle (vault), bundle_id, frida_mode, created_at`.
  Password is POSTed once, stored only as a vault handle, never returned.
- `preflight_results` — latest readiness JSON per assessment (for the panel + gating).
- New evidence kinds: `frida-script`, `frida-trace`, `mitm-flow`, `burp-issue`.
- New capability profile `authorized_device_runtime` — permits non-idempotent on-device actions, still
  gates `external_effect`.

---

## Phase 1 — Device session + iOS runtime (Frida)  **[highest-value unlock]**

Device session resolves the registered device; the existing SSH tools (`ios_locate_containers`,
`ios_filesystem_snapshot`, keychain pull) finally run **live** instead of checkpointing. New Frida tools,
each returning structured evidence that satisfies the gates the lead needs:

- `app_spawn` / `app_attach` / `app_kill` — early-instrumentation vs attach.
- `frida_enumerate` — classes/modules/loaded libraries.
- `frida_run_script` — run a (vetted, sandboxed-by-profile) instrumentation script.
- `frida_ssl_unpin` — defeat TLS pinning so dynamic traffic is visible.
- `frida_jb_bypass` — defeat jailbreak/anti-debug detection (app-specific; see risks).
- `frida_dump_keychain` — runtime Keychain items via `SecItemCopyMatching` hooking (vs the static DB pull).
- `frida_trace` — file I/O / `NSUserDefaults` / crypto API / network calls at runtime.
- `app_invoke_url_scheme` — drive deeplinks/custom schemes and observe handling.

Result: static leads such as `INSECURE_LOCAL_STORAGE`, `OVERBROAD_ENTITLEMENT`, `ATS_ARBITRARY_LOADS`,
`CUSTOM_URL_SCHEME` are now **validated autonomously** by the agent instead of raising a checkpoint.

---

## Phase 2 — Dynamic traffic (mitmproxy + Burp Pro, both)

- **mitmproxy (always-on capture):** `mitm_start` / `mitm_stop` run `mitmdump` with a flow-logging script;
  `mitm_flows` ingests flows as `mitm-flow` evidence and reuses `net_hypotheses.derive` so live endpoints
  seed their own candidates. Device proxy set via Frida or prefs; **CA trust on iOS may require a one-time
  human profile-trust step** (a legitimate checkpoint).
- **Burp Pro (active-scan booster) via MCP:** bridge tools to drive scans and read `proxy history`,
  `sitemap`, and `issues`; Burp issues become `burp-issue` evidence/candidates. Findings are de-duplicated
  and merged with mitm-derived ones by (class, endpoint).
- Both run together: mitm is the autonomous capture spine; Burp adds depth when reachable (preflight D).

---

## Phase 3 — macOS thick-client runtime

A parallel driver (the platform runs on the Mac, so the target runs locally):
- Launch under instrumentation; Frida-on-macOS attach/spawn.
- Syscall/file tracing: `fs_usage`, `dtruss` (note SIP constraints), `log stream` for unified logging.
- Traffic via mitmproxy (app/system proxy) or Burp.
- Runtime checks: XPC service enumeration/abuse, TCC prompts/abuse, Keychain access, entitlement/hardened-
  runtime behavior, launchd persistence at runtime (complements the static persistence graph).

---

## Phase 4 — Root orchestrator + NL objective

A planner above the worker loop: takes a natural-language objective ("test this app"), runs PREFLIGHT,
then sequences STATIC → SCOPE → SYSTEM → RUNTIME → DYNAMIC → CORRELATE → REPORT, managing device/app
session setup/teardown and pausing only for blocked preflight or genuine human steps (biometrics, CA
trust). This is the "connect the device and tell it to go" layer.

---

## Phase 5 — Report upgrade

Runtime/dynamic findings carry: the Frida script/PoC used, the captured request/response flow, the trace
excerpt, and reproduction steps — so each validated finding is independently reproducible by a human.

---

## Cross-cutting risks (named up front, not discovered late)

- **Frida version lock-step** — host tools and device `frida-server` must match exactly; Phase 0 enforces.
- **App-specific defenses** — TLS pinning, jailbreak/anti-debug, RASP (e.g. Protectt.ai-class protections
  seen on real banking apps) may need per-app bypass scripts; the agent must detect failure and surface it,
  not loop blindly.
- **spawn vs attach** — early hooks (pinning, JB bypass) require spawning the app, not attaching late.
- **Transport** — USB (`iproxy`) vs network Frida; both supported, preflight reports which.
- **iOS CA trust** — installing+trusting the mitm/Burp CA profile can be a one-time human checkpoint.
- **macOS SIP / hardened runtime** — constrains `dtrace`/attach; detect and degrade with a clear message.
- **Non-determinism** — a local model driving real UIs/traffic is noisy; budgets, repeat-guards and the
  gates keep it honest; validation subagent can double-check runtime claims.

---

## Build order & done-criteria

- **M0 (Phase 0):** readiness endpoint + panel; every check A–F with messages; orchestrator honors the
  readiness level. Done = connecting/not-connecting the device, breaking Frida versions, stopping
  Burp/mitm each produce the correct status and the correct refusal/degrade.
- **M1 (Phase 1):** device session + live SSH tools + core Frida tools; ≥3 static leads validated
  autonomously on the real device in a live run.
- **M2 (Phase 2):** mitm capture → candidates; Burp bridge → issues; a dynamic finding validated from a
  real captured flow.
- **M3 (Phase 3):** a macOS thick-client taken from upload → runtime finding locally.
- **M4 (Phase 4):** single NL objective drives the whole chain end to end.
- **M5 (Phase 5):** report carries runtime PoCs/flows.

Each milestone: direct-to-main, tests green, CHANGELOG updated, verified live where a device/model is
involved.
