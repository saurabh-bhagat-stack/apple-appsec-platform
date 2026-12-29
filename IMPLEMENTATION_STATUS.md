# Implementation status

The full evidence-gated workflow is built and tested (see `CHANGELOG.md` for the detailed history):

- Ingest (IPA/PKG/DMG/app, HAR/Postman/OpenAPI import), passive URL discovery, and the deep static
  battery (ATS incl. web-content/media/local-networking/TLS-downgrade, updaters, installer scripts,
  launch/persistence plists, writable paths, local storage + SQLite, privacy manifest + usage
  descriptions, Hermes, entitlements, embedded secrets, custom URL schemes).
- `static_hypotheses.derive` turns static facts into candidate hypotheses + coverage touches.
- Mandatory scope confirmation; capability profiles gating side-effect classes.
- Autonomous loop (Qwen via Ollama) that works confirmed URL targets **and** open static candidates,
  with per-assessment budgets persisted/restored/enforced and a hardened, fence-tolerant decision parser.
- Human checkpoints with a device/runtime evidence-capture upload and run resume.
- Six-gate validation, finding correlation, MASVS/API coverage, and a full PDF report.
- Static-only (pure-artifact) assessments run end to end; an e2e test drives a synthetic IPA through the
  whole production path with only the model stubbed.

Remaining work is inherently **target-environment execution** and cannot be completed offline: native
Apple tooling (codesign/otool/pkgutil/hdiutil), a real Ollama/Qwen model, an interactive jailbroken iPhone
for root/Keychain capture, exact Hermes bytecode toolchains, and real package lifecycle states. These are
surfaced as `blocked` limitations or human checkpoints by design.
