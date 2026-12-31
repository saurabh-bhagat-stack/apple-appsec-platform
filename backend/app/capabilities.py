from __future__ import annotations
from backend.app.tool_registry import catalog
from backend.app import tool_schemas

# capability_profile -> side-effect classes the autonomous loop may execute without a human checkpoint.
_RUNTIME = {'read_only', 'idempotent_mutation', 'non_idempotent_mutation'}
ALLOWED_SIDE_EFFECTS = {
    'internal_disposable_uat':   {'read_only', 'idempotent_mutation'},
    'read_only_prod':            {'read_only'},
    # on an authorized disposable jailbroken device, runtime instrumentation may mutate app state.
    'authorized_device_runtime': _RUNTIME,
    # authorized to drive an external MCP tool (e.g. Burp active scan) during the engagement.
    'authorized_external_mcp':   _RUNTIME,
    # both: on-device instrumentation AND external MCP tools (an iOS runtime + Burp engagement).
    'authorized_full_runtime':   _RUNTIME,
    'default':                   {'read_only'},
}
# Privileged tools are offered ONLY under profiles that authorize that privilege, even if their
# side-effect class would otherwise be allowed — so device/MCP tools never surface without an
# explicit authorization choice. A tool's privilege matches a key by prefix (e.g. 'device_mobile').
PRIVILEGE_PROFILES = {
    'device': {'authorized_device_runtime', 'authorized_full_runtime'},
    'mcp':    {'authorized_external_mcp', 'authorized_full_runtime'},
}
DEVICE_PROFILES = PRIVILEGE_PROFILES['device']   # back-compat alias

def allowed_side_effects(profile: str | None) -> set[str]:
    return ALLOWED_SIDE_EFFECTS.get(profile or 'default', ALLOWED_SIDE_EFFECTS['default'])

def tools_for(kind: str, profile: str | None) -> list[dict]:
    """Registered tools the model may choose for a target of this kind under this profile.

    Network tools are only offered for HTTP/GraphQL targets; a tool whose side-effect
    class is outside the profile's allow-set is never offered.
    """
    allow = allowed_side_effects(profile)
    prof = profile or 'default'
    out = []
    for d in catalog():
        if not tool_schemas.is_model_drivable(d['name']):
            continue                                      # operator/pipeline tool: the server cannot build its
                                                          # args from a model decision, so never offer it to the loop
        priv = str(d.get('privilege') or '')
        gated = next((profs for key, profs in PRIVILEGE_PROFILES.items() if priv.startswith(key)), None)
        if gated is not None and prof not in gated:
            continue                                      # privileged (device/mcp) tools gated to authorizing profiles
        if d['side_effect_class'] not in allow:
            continue
        # research tools (web_search) are not target traffic — offer them for every target kind, all profiles.
        if d.get('network') and priv != 'research' and kind not in ('http', 'graphql'):
            continue
        out.append(d)
    return out

def tool_permitted(tool_name: str, kind: str, profile: str | None) -> bool:
    return any(d['name'] == tool_name for d in tools_for(kind, profile))
