# Three-Mode Assessment — Design Plan

**Status:** approved on paper, not yet built
**Date:** 2026-12-30
**Supersedes:** the capability-profile + setup-tabs model for new assessments

---

## Goal

Make starting an assessment one clear path instead of a wall of setup tabs. The user
picks a **platform**, then a **mode** (how deep to go), and the rest of the wizard only
shows the screens that mode needs. Everything required to initiate an assessment is
collected up front; the one thing that can't be front-loaded (scope) is filled in the
background and confirmed at the end.

---

## 1. Platform first, then mode

Screen 0 of New Assessment is the platform:

- **iOS** → the iOS modes, agents and device flow below.
- **macOS** → its own track with its own options, config and agents (macOS has no
  jailbreak / frida-server story — built separately).

**Build iOS first. The macOS track is reserved** and designed on its own later.

---

## 2. The three modes

Each mode is a superset of the one before it — one pipeline, "how far down do we go".

| Mode | What it does | Needs |
|---|---|---|
| **Static** | Decompile and dig deep into every file in the build. Findings + unconfirmed candidates. | Just the build. No device. |
| **On-Device** | Static **+ System + Runtime.** Install, inspect what the install writes, launch, watch files while it runs. **No traffic.** | Jailbroken device, Frida, jailbreak/root-detection bypass. |
| **Full Live** | On-Device **+ live traffic** (Burp/mitm) while the app is driven. | All of On-Device **+ proxy + CA trust + SSL-pinning bypass.** |

### The four analysis surfaces (internal)

1. **Static** — build on disk: binary, Info.plist, entitlements, provisioning profile,
   frameworks, strings, URL schemes, ATS config, hardcoded secrets, insecure APIs.
   *(all modes)*
2. **System** — right after install, before first run: what files/data the install
   writes to the sandbox, keychain, plists. *(On-Device, Full Live)*
3. **Runtime** — app running: launch, exercise, watch files it generates; Frida hooking,
   jailbreak/pinning bypass, runtime secrets. *(On-Device, Full Live)*
4. **Dynamic / traffic** — live MITM via Burp/mitm while the app is driven. *(Full Live)*

Static is phase 1 of **both** device modes — it is never rebuilt. Static findings become
the hypotheses the device phases go and prove (this is what the reasoning-chain work is
for: a static candidate → the runtime capture that confirms it → correlate back).

---

## 3. The wizard flow

```
Platform → Mode → Build → Device (On-Device / Full Live only) → Review
```

- **Platform** — iOS / macOS.
- **Mode & basics** — pick Static / On-Device / Full Live, then name · environment · model.
- **Build** — upload the `.ipa`/`.app`. **Static analysis starts in the background immediately.**
- **Device & readiness** — *skipped entirely in Static mode.* Connect the device → auto
  readiness checklist (below). Bypasses run here and show green/amber/red.
- **Review** — summary + the scope list (populated by the background analysis) →
  **you review, edit, press Run.**

### Scope timing — DECIDED

**The wizard never blocks on analysis.** The assessment is created immediately; static
analysis runs in the background; the scope list populates itself; the user confirms/edits
it at the Review screen (or on the Overview if analysis is still running). No loading-screen
wait. Chosen because deep analysis is intentionally slow — the user should never sit
watching it spin.

### Start — DECIDED

**Nothing auto-runs.** Create stops at "ready". The user reviews scope — and can change it
if something's missing or mis-selected — then presses Run.

---

## 4. Device: detect & install

- **Detect** installed apps with `frida-ps -Uia`; show the list; user picks the target.
- **Install** is normally done by the user. The build the user uploads is the same version
  that goes on the device, so version mismatch is a non-issue; if `frida-ps` doesn't find
  the build, the user installs it.
- **"Push & install"** (platform installs the uploaded build itself) is an **optional
  button reserved for later**, once front/back end is stable — not in the first cut.

### Readiness checklist (auto, shown live)

Auto-detect & show (read-only): device identity (model, iOS version, name, UDID),
jailbreak status + type, Frida host+device version **match**, SSH reachability, and for
Full Live: proxy up + CA installed & trusted. Auto-heal where safe: start frida-server,
re-check versions, (re)install CA, mount developer image.

### When a bypass fails

Never fake it, never die silently. **Fall to the mode below and report the failure as a
finding.** Three outcomes per checklist line: green (continue), amber (continue with less
coverage, say what's missing), red (blocks this mode → auto-drop to the mode below, keep
everything gathered). Examples:

- Frida won't attach / version mismatch → red for device modes; restart frida-server and
  retry once; still failing → drop to Static.
- Jailbreak-detection bypass fails → try known scripts; if the app still won't run, offer
  manual launch or record **"app has working jailbreak detection"** as a finding.
- SSL-pinning bypass fails (Full Live) → auto-drop Full Live → On-Device, keep all file/runtime
  evidence, log **"traffic capture blocked by certificate pinning"** as a finding + coverage gap.

A defense that *works* is itself a finding, not just an error.

---

## 5. Running the app

- **Default: the user drives** the app by hand; the agent watches files/traffic and correlates.
- **Agent-driven tapping is an optional toggle** — off by default. When on, it genuinely
  works (launch, tap, select), built for a capable model — not a dead skeleton sitting there.

---

## 6. Static depth & coverage

- **No budget limits.** Local GPU + local model do the work, so **dig deep into every file**,
  slow is fine, miss nothing. (Not "cover the surface and spend budget where signal is".)
- A **coverage ledger** records what was covered so the report can prove completeness.

---

## 7. Killing "investigation needed"

Uncertain candidates get their own unconfirmed bucket in the report, but the agent actively
tries to **close** them first:

- **Web-search** the knowledge it lacks (see rule below).
- In On-Device / Full Live, **prove them on the device**.

Goal: the report is not a pile of "please investigate" at the end.

---

## 8. Internet search rule (HARD)

Search **names, identifiers, techniques, CVEs, libraries only** — e.g. "what is framework
xyz / what is this key for / what does this library do". **Never** send actual key values,
app bytes, strings, or secrets out. Search the *identifier*, never the *value*.

---

## 9. Checkpoints — revisited

The old "human uploads evidence" checkpoints go away:

- **Static** resolves candidates via internet search.
- **On-Device / Full Live** resolve them via auto-capture.

What remains are a few honest, explicit **pauses** in the flow (authorize device, user taps
through a login, approve an install) — not a backlog of checkpoints to fill. If nothing
genuinely needs a human, the checkpoint concept is scrapped.

---

## 10. Architecture changes

The current capability-profiles + setup-tabs structure gets reworked around
**platform + mode + the staged pipeline** (static → system → runtime → dynamic), gated by
mode. Restructure where the new design needs it rather than bolt it on. User is fine with
architecture changes.

---

## Build order (tick off as built)

- [x] Platform selector (iOS / macOS) as wizard screen 0; macOS routes to a reserved stub. *(0.44.0)*
- [x] Mode selector (Static / On-Device / Full Live) + basics on one screen. *(0.44.0)*
- [x] Mode drives which screens appear (Device screen hidden in Static). *(0.44.0)*
- [x] Build upload triggers background static analysis; wizard doesn't block. *(0.45.0)*
- [x] Scope list populates in background and is shown at Review *(0.45.0)*; targets are confirmable/editable (Active/Passive/Excluded) in-wizard and "Confirm scope" marks it ready, preserving the capability profile. *(0.46.0)*
- [ ] Create stops at "ready"; Run is a deliberate user action.
- [x] Device readiness checklist (auto-detect + auto-heal + green/amber/red). Identity auto-detected over SSH (model/iOS/name/UDID); `POST /preflight/heal` runs safe fixes (start frida-server) then re-checks; level is mode-aware (traffic engine required only for Full Live). *(0.47.0)*
- [x] `frida-ps -Uia` app detection + picker. `GET /device/apps` lists installed apps (Frida bindings), `PUT /device/bundle` sets the target; "Detect installed apps" picker on the wizard Device step, Device tab and Readiness tab. *(0.48.0)*
- [x] Bypass-failure handling: fall to mode below + record defense as a finding. Pure `bypass.py` classifies failed `ssl_unpin`/`jb_bypass` recipes; `effective_mode` column + `apply_bypass_failure` record an informational finding + coverage gap and drop the mode (auto in the run loop; `POST /bypass-failure` manual, covers `frida_attach`); header shows `effective: <mode> ↓`. *(0.49.0)* — staged pipeline still reads `effective_mode` to gate phases (next).
- [x] Staged pipeline: static → system → runtime → dynamic, gated by mode. Pure `pipeline.py` maps tools→stages and modes→stages; the run reads `effective_mode` (honours bypass drops), Static stops after static, the agent loop gates each tool by its stage, `GET /pipeline` + an Overview Pipeline card show per-stage status. *(0.50.0)*
- [x] Coverage ledger (prove completeness). Pure `ledger.py` classifies every file in the extracted build (category + which analyzers cover it); `GET /ledger` enumerates the workspace live and reports analyzed / catalogued / skipped with a completeness %; the Coverage tab shows a File coverage ledger card above the control table. Verified on a real 532-file / 163.5 MB build: 100% accounted, 0 skipped. *(0.51.0)*
- [x] Candidate auto-resolution: web-search + device proof before reporting as unconfirmed. New `web_search` tool (research privilege, static-stage so it runs in every mode, permitted under every profile); the validate_candidate prompt/context tell the agent to close a knowledge-gap lead by researching the identifier instead of a human_checkpoint; resolutions are stamped (`facts.resolution` with query + citations); `GET /candidates` + a Candidates tab bucket leads into validated / resolved / needs-investigation, and the report splits the appendix the same way. *(0.52.0)*
- [x] Internet-search guardrail: identifiers only, never values. Code-enforced in `research.py` (`is_value_like`/`sanitize_query`): secrets, keys, JWTs, hex/base64 blobs, URLs, emails, IPs, hostnames and reverse-DNS bundle ids are stripped before any query leaves the process; `web_search` refuses a query with nothing safe left; the query builder only emits generic class-derived terms. Verified end-to-end through the real tool executor (value never reached the backend). *(0.52.0)*
- [x] Remove evidence-upload checkpoints; keep only explicit human pauses. The per-lead device-capture backlog (`_raise_device_checkpoints`/`device_capture_for`) and the `POST /checkpoints/{id}/evidence` upload are gone; a lead the agent can't prove stays an unconfirmed candidate and the run completes. Genuine pauses remain (authorize device / tap login / approve install, and the model's `human_checkpoint`), satisfied by `POST /checkpoints/{id}/ack` + resume (no upload). The Checkpoints tab is reframed as "Human pauses". *(0.53.0)*
- [x] Backend restructure around platform + mode + pipeline — the 1,775-line `main.py` god-module decomposed in four behavior-preserving steps (217 tests green throughout): 1/n persistence + core helpers → `backend/app/db.py` *(0.54.0)*; 2/n all 80 routes → nine domain modules under `backend/app/routes/` + request bodies → `backend/app/schemas.py` *(0.55.0)*; 3/n orchestration engine (stage workers + agent loop) → `backend/app/orchestrator.py` *(0.56.0)*; 4/n built-in tool catalog → `backend/app/register_tools.py` *(0.57.0)*. `main.py` is now **495 lines**: app assembly + config + the MCP/preflight/device service helpers + router includes. (Those service helpers could later move to a `services/` package, but the god-module is gone.)
- [x] Agent can actually drive the static battery (fix the broken candidate-validation path). The bundle analyzers were offered to the loop but uncallable — `resolve_args` injected server-owned args only for network/device tools, so a `(root,out)` analyzer got the model's guessed `path=` kwarg and raised every time, and `model_arg_spec` showed the model no schema. New `ARTIFACT_TOOL_SCHEMAS`/`build_artifact_args` (`tool_schemas.py`) + `orchestrator._artifact_ctx(aid)` inject the extracted-build root/out + located `Info.plist`/privacy-manifest/`.app`/JS-bundle; the analyzers take no model args (no build-escape, no bad-kwarg crash). `capabilities.tools_for` now offers only model-drivable tools (schema-backed / self-driven / no-required-args), dropping operator-only tools (29→18). Failed calls are charged (`tool_failures`) and fed back as an error observation, and the previously-dead `no_progress_turns` guard is wired in `_work`, so a spinning loop halts. Verified: 224 tests (7 new), real-data integration on the QA build, and a live Qwen run where `plist_parse` (which had failed 12×) completed and chained to `storage_candidate_scan`. *(0.58.0)*

## Deferred / later

- [ ] "Push & install" (platform installs the uploaded build itself).
- [ ] macOS track (its own modes, config, agents).
- [ ] Agent-driven app tapping with a capable model (toggle exists; off by default).
