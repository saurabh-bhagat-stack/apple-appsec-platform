# Next steps

The offline platform is complete and tested; the remaining work needs real target environments:

1. **Target Mac / device run** — `./setup.sh && ./test.sh && ./start.sh`, save `./doctor.sh` output, then
   exercise a real IPA and PKG with native Apple tooling present and a running Ollama/Qwen model.
2. **Interactive device capture** — exercise the checkpoint → device-capture → resume flow against an
   authorized jailbroken iPhone (SSH root, Keychain DB/WAL/SHM, container snapshot).
3. **Hermes toolchain** — build/register the exact `hbcdump` toolchain matching the app's HBC version.
4. **Network-side candidate derivation (optional)** — mirror `static_hypotheses` for passive HTTP
   signals (security headers, cookie flags, CORS, TLS) so URL assessments also seed candidates.
