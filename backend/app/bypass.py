"""Bypass-failure handling (run behaviour).

A runtime defense that defeats our baseline bypass is not an error to swallow — it is a *finding*, and a
reason to fall to the mode below while keeping everything already gathered (never fake it, never die
silently). Every decision here is PURE (no DB, no device): classify a completed tool call, decide the
fall-through, and produce the finding + coverage gap. main.py applies them (records the finding/coverage
and drops the assessment's effective mode).

Three outcomes per checklist line: green (continue), amber (continue with less coverage), red (blocks this
mode → auto-drop to the mode below). A defense that *works* is itself a finding."""
from __future__ import annotations

# assessment modes, lowest capability first
MODE_ORDER = ['static', 'on_device', 'full_live']

# bypass kind -> fall-through spec.
#   drop_to : the mode to fall back to when this bypass fails
#   finding : (title, severity, klass, description) — severity 'informational' (a working defense is not a vuln)
#   coverage: (MASVS control, limitation text) — the coverage gap the failed bypass leaves
BYPASSES = {
    'frida_attach': {
        'drop_to': 'static',
        'finding': ('Runtime instrumentation unavailable — Frida could not attach', 'informational',
                    'runtime_instrumentation_blocked',
                    'Frida could not attach to the target on the device (after a frida-server restart and one retry). '
                    'On-device runtime and live-traffic testing are not possible; the assessment falls back to Static '
                    'with all evidence already gathered kept.'),
        'coverage': ('MASVS-RESILIENCE',
                     'Runtime instrumentation unavailable (Frida could not attach); runtime checks not performed.'),
    },
    'jailbreak_detection': {
        'drop_to': 'static',
        'finding': ('App enforces jailbreak detection (baseline bypass defeated)', 'informational',
                    'jailbreak_detection_present',
                    'The app detects the jailbroken device and the baseline bypass scripts did not defeat it, so it '
                    'would not run under instrumentation. A working jailbreak-detection control is itself a reportable '
                    'finding (defense present). Runtime testing falls back to Static with evidence kept; manual launch '
                    'can be attempted.'),
        'coverage': ('MASVS-RESILIENCE',
                     'Jailbreak detection active and not bypassed; app would not run instrumented.'),
    },
    'ssl_pinning': {
        'drop_to': 'on_device',
        'finding': ('App enforces TLS certificate pinning (baseline unpinning defeated)', 'informational',
                    'ssl_pinning_present',
                    'The app enforces TLS certificate pinning and the baseline SSL-unpinning bypass did not defeat it, '
                    'so proxied traffic could not be captured. Working certificate pinning is itself a reportable '
                    'finding (defense present). Live-traffic testing drops to On-Device; all file/runtime evidence '
                    'already gathered is kept.'),
        'coverage': ('MASVS-NETWORK',
                     'Live traffic not captured — TLS certificate pinning active and not bypassed.'),
    },
}


def spec(kind: str):
    return BYPASSES.get(kind)


def drop_mode(mode: str, drop_to: str) -> str:
    """Return the LOWER of the current effective mode and the bypass's drop_to — a fall-through never
    raises the mode, and an unknown current mode is treated as the highest (so it can still drop)."""
    cur = MODE_ORDER.index(mode) if mode in MODE_ORDER else len(MODE_ORDER) - 1
    tgt = MODE_ORDER.index(drop_to) if drop_to in MODE_ORDER else 0
    return MODE_ORDER[min(cur, tgt)]


def outcome(result) -> str:
    """Classify a Frida recipe ToolResult dict as 'ok' | 'failed' | 'blocked'. Pure.

    A bypass counts as 'ok' only when the script positively CONFIRMED success (a {'note': ...} send).
    'blocked' means it could not run at all (frida/device unavailable). Anything unconfirmed — script
    errors, an {'error': ...} send, or no confirmation — is 'failed' (we never assume a bypass worked)."""
    if not isinstance(result, dict):
        return 'failed'
    st = result.get('status')
    if st == 'blocked':
        return 'blocked'
    if st == 'error':
        return 'failed'
    msgs = (result.get('facts') or {}).get('messages') or []
    if any(isinstance(m, dict) and m.get('error') for m in msgs):
        return 'failed'
    return 'ok' if any(isinstance(m, dict) and m.get('note') for m in msgs) else 'failed'


# which recipe proves which defense when it FAILS
_RECIPE_BYPASS = {'ssl_unpin': 'ssl_pinning', 'jb_bypass': 'jailbreak_detection'}


def classify(tool_name: str, args, result) -> str | None:
    """Map a completed tool call to a bypass kind that FAILED (and so needs fall-through), or None. Pure.
    Only the two baseline bypass recipes are auto-classified; 'frida_attach' is driven explicitly (it
    needs the restart-and-retry-once logic before it is declared failed)."""
    if tool_name == 'frida_recipe':
        recipe = (args or {}).get('recipe')
        if recipe in _RECIPE_BYPASS and outcome(result) != 'ok':
            return _RECIPE_BYPASS[recipe]
    return None
