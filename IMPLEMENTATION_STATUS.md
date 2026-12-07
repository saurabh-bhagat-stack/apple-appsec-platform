# Implementation status v0.13

Offline v1.5 implementation now also includes generic registered-tool execution with timeout/scope enforcement/fingerprints, explicit iOS S0-S7 and macOS M0-M8 runtime state validation, plaintext/local-storage candidate scanning and SQLite inventory. Offline tests pass.

Remaining evidence gap is target-environment execution: native Apple tooling, actual Ollama/Qwen, interactive iPhone root/Keychain, exact HBC98 execution and real package lifecycle states.
