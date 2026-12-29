# Changelog
## 0.19.0
- Per-assessment budget tracking: the loop now persists its `Usage` (tool attempts, network requests, model turns/failures, no-progress) on the graph state, restores it when a run resumes so a paused-and-resumed assessment keeps spending one budget, and halts the run when any limit is reached. `GET /assessments/{id}/budgets` now reports the real persisted usage and whether it is exhausted instead of a fresh zeroed stub.
- Checkpoint → device-capture → resume flow: a `checkpoints` table now persists every checkpoint the loop raises (linked to the hypothesis it was raised for, with its `required_evidence`); `GET /assessments/{id}/checkpoints` lists them and `POST /assessments/{id}/checkpoints/{cpid}/evidence` lets a human upload the evidence they captured on the authorized device, which is attached to the hypothesis and marks the checkpoint satisfied. On resume the loop finds the hypothesis now carries that evidence and can close the remaining gates. `POST /checkpoints` (manual iOS/mac checkpoints) persists rows too.
## 0.18.0
- The autonomous loop now works the open static candidate hypotheses after the URL targets: for each candidate it builds a validate-candidate context (the claim, its `required_evidence`, and the static/device tools the profile allows — network tools stay target-only), lets the model produce evidence and attach gate facts to the same hypothesis, re-runs the 6 gates, and promotes it to a finding only if they all pass; otherwise the model closes it or requests a human checkpoint (e.g. when a device or runtime state is needed). `_upsert_hypothesis` now preserves a candidate's class/severity when the model updates it and accepts a default hypothesis id, and the per-decision dispatch is shared between the target and candidate loops.
## 0.17.0
- Deep analysis now derives candidate hypotheses and coverage from the static facts (`static_hypotheses.py`): ATS arbitrary/exception loads, insecure Sparkle updater (HTTP feed / no signing key), risky installer scripts, launch persistence, sensitive local storage and world-writable paths become `discovered` leads with a `required_evidence` list, and the MASVS/API coverage controls they touch move off `untested`. Candidates are never auto-validated, so they do not become findings until an agent/human supplies reproduction + impact. Declared behavior (privacy tracking, Hermes presence) updates coverage only.
## 0.16.0
- The loop now advertises each tool's model-arg schema to the model in `allowed_tools` (`tool_schemas.model_arg_spec`), and the system prompt tells it to populate `typed_arguments` to match and to omit server-injected connection params, so a live model fills tool args correctly instead of guessing.
## 0.15.0
- Added per-tool network argument schemas (`tool_schemas.py`): the loop validates the model's `typed_arguments` against each network tool's real signature before dispatch and injects server-owned connection params, replacing the generic merge that passed kwargs some tools don't accept (`cors_check` has no `headers`; the provider key checks take `key`/`proxy` only). Missing/invalid args now raise a clear `ToolArgError` instead of a `TypeError`.
## 0.14.0
- Wired the autonomous agent loop into the real multi-phase cycle: budgeted, hypothesis-driven, scope-enforced, driven by `AgentRuntime` with per-decision tool dispatch through the registered-tool executor.
- Added `capabilities.py` (capability-profile side-effect gating) and persisted `capability_profile` on the assessment at scope confirmation.
- Enforced server-owned destination/transport (`resolve_args`) so the model can never escape the confirmed target host, and forced a human checkpoint for any side-effect class outside the profile's allow-set.
- Validation now runs the 6 gates per hypothesis against its own evidence; only validated hypotheses correlate into findings; `pause`/`resume`/`cancel` are honored cooperatively and resume re-enters the loop from persisted graph state.
## 0.13.0
- Added generic tool executor, runtime-state model, local storage candidate scanner and SQLite inventory.
## 0.12.0
- Added installer/persistence/privacy/updater analysis.
