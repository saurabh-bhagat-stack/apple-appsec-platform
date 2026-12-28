from __future__ import annotations
from backend.app.tool_registry import catalog

# capability_profile -> side-effect classes the autonomous loop may execute without a human checkpoint.
ALLOWED_SIDE_EFFECTS = {
    'internal_disposable_uat': {'read_only', 'idempotent_mutation'},
    'read_only_prod':          {'read_only'},
    'default':                 {'read_only'},
}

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
        if d['side_effect_class'] not in allow:
            continue
        if d.get('network') and kind not in ('http', 'graphql'):
            continue
        out.append(d)
    return out

def tool_permitted(tool_name: str, kind: str, profile: str | None) -> bool:
    return any(d['name'] == tool_name for d in tools_for(kind, profile))
