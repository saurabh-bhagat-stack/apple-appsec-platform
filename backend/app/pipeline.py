"""Staged pipeline (run sequencing), gated by mode.

One pipeline — static → system → runtime → dynamic — and the mode decides how far down it goes. Each mode is
a superset of the one before it; static is phase 1 of every mode and is never rebuilt.

  static   — build on disk (binary, Info.plist, entitlements, strings, ATS, secrets).       all modes
  system   — right after install: what the install writes to the sandbox/keychain/plists.    on_device, full_live
  runtime  — app running: Frida hooking, jailbreak/pinning bypass, runtime secrets.          on_device, full_live
  dynamic  — live traffic (MITM via Burp/mitm) and active network/API probing.               full_live

Everything here is PURE (no DB, no device): which stages a mode includes, which stage a tool belongs to, and
whether a tool may run in a given mode. main.py reads the assessment's EFFECTIVE mode (after any bypass
fall-through) and uses these to gate the agent loop and sequence the run."""
from __future__ import annotations

STAGES = ['static', 'system', 'runtime', 'dynamic']

MODE_STAGES = {
    'static':    ['static'],
    'on_device': ['static', 'system', 'runtime'],
    'full_live': ['static', 'system', 'runtime', 'dynamic'],
}

# Device tools split across two stages, so they are mapped by name (privilege alone can't tell them apart).
SYSTEM_TOOLS = {'ios_locate_containers', 'ios_filesystem_snapshot', 'ios_read_storage_item',
                'ios_storage_inventory', 'ios_ssh_profile'}
RUNTIME_TOOLS = {'frida_enumerate_apps', 'frida_recipe', 'frida_run_script'}
# Research tools (web_search) are knowledge lookups, not target/device activity — they belong to the
# static stage so a knowledge-gap candidate can be resolved in EVERY mode, Static included.
RESEARCH_TOOLS = {'web_search'}


def stages_for(mode: str) -> list:
    """Stages included by a mode. An unknown/empty mode (legacy assessments) gets the full pipeline, so
    existing behaviour is never silently narrowed."""
    return MODE_STAGES.get(mode or '', list(STAGES))


def stage_of_tool(name: str, privilege: str = '', network: bool = False) -> str:
    """Which pipeline stage a tool belongs to. Known device tools are mapped by name; otherwise a device
    tool is runtime, a network/MCP tool is dynamic, and everything else (pure build analysis) is static."""
    if name in RESEARCH_TOOLS or (privilege or '') == 'research':
        return 'static'
    if name in SYSTEM_TOOLS:
        return 'system'
    if name in RUNTIME_TOOLS:
        return 'runtime'
    p = privilege or ''
    if p.startswith('device'):
        return 'runtime'
    if network or p.startswith('mcp'):
        return 'dynamic'
    return 'static'


def tool_allowed(name: str, mode: str, privilege: str = '', network: bool = False) -> bool:
    """True if a tool's stage is included in the (effective) mode — the per-tool mode gate for the loop."""
    return stage_of_tool(name, privilege, network) in stages_for(mode)


def plan(mode: str, effective_mode: str | None = None) -> list:
    """Per-stage status for the UI/run: 'enabled' (in the effective mode), 'dropped' (the chosen mode
    included it but a bypass fall-through removed it), or 'excluded' (the chosen mode never included it)."""
    eff = effective_mode or mode
    in_mode = set(stages_for(mode))
    in_eff = set(stages_for(eff))
    out = []
    for s in STAGES:
        if s in in_eff:
            st = 'enabled'
        elif s in in_mode:
            st = 'dropped'
        else:
            st = 'excluded'
        out.append({'stage': s, 'status': st})
    return out
