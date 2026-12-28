# Changelog
## 0.14.0
- Wired the autonomous agent loop into the real multi-phase cycle: budgeted, hypothesis-driven, scope-enforced, driven by `AgentRuntime` with per-decision tool dispatch through the registered-tool executor.
- Added `capabilities.py` (capability-profile side-effect gating) and persisted `capability_profile` on the assessment at scope confirmation.
- Enforced server-owned destination/transport (`resolve_args`) so the model can never escape the confirmed target host, and forced a human checkpoint for any side-effect class outside the profile's allow-set.
- Validation now runs the 6 gates per hypothesis against its own evidence; only validated hypotheses correlate into findings; `pause`/`resume`/`cancel` are honored cooperatively and resume re-enters the loop from persisted graph state.
## 0.13.0
- Added generic tool executor, runtime-state model, local storage candidate scanner and SQLite inventory.
## 0.12.0
- Added installer/persistence/privacy/updater analysis.
