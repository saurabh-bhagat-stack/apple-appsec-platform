from __future__ import annotations
from backend.app.tool_registry import catalog

# capability_profile -> side-effect classes the autonomous loop may execute without a human checkpoint.
ALLOWED_SIDE_EFFECTS = {
    'internal_disposable_uat':   {'read_only', 'idempotent_mutation'},
    'read_only_prod':            {'read_only'},
    # on an authorized disposable jailbroken device, runtime instrumentation may mutate app state.
    'authorized_device_runtime': {'read_only', 'idempotent_mutation', 'non_idempotent_mutation'},
    'default':                   {'read_only'},
}
# device (Frida/on-device) tools are offered ONLY under these profiles, even if their side-effect class
# would otherwise be allowed — so they never surface without an authorized, connected device.
DEVICE_PROFILES = {'authorized_device_runtime'}

def allowed_side_effects(profile: str | None) -> set[str]:
    return ALLOWED_SIDE_EFFECTS.get(profile or 'default', ALLOWED_SIDE_EFFECTS['default'])

def tools_for(kind: str, profile: str | None) -> list[dict]:
    """Registered tools the model may choose for a target of this kind under this profile.

    Network tools are only offered for HTTP/GraphQL targets; a tool whose side-effect
    class is outside the profile's allow-set is never offered.
    """
    allow = allowed_side_effects(profile)
    out = []
    for d in catalog():
        if str(d.get('privilege') or '').startswith('device') and (profile or 'default') not in DEVICE_PROFILES:
            continue                                      # on-device tools gated to device profiles only
        if d['side_effect_class'] not in allow:
            continue
        if d.get('network') and kind not in ('http', 'graphql'):
            continue
        out.append(d)
    return out

def tool_permitted(tool_name: str, kind: str, profile: str | None) -> bool:
    return any(d['name'] == tool_name for d in tools_for(kind, profile))
