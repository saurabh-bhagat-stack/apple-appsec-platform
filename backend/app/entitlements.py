from __future__ import annotations
import json, plistlib
from pathlib import Path
from backend.app.engine import ToolResult

# entitlement keys worth surfacing; signed-binary entitlements need codesign on macOS, so this
# reads *.entitlements plists present in the extracted tree (xcarchive/dev builds carry them).
ENT_KEYS = ('keychain-access-groups', 'application-identifier', 'com.apple.developer.associated-domains',
            'com.apple.security.application-groups', 'aps-environment', 'get-task-allow',
            'com.apple.developer.default-data-protection', 'com.apple.security.app-sandbox')


def entitlements_scan(root: Path, out: Path) -> ToolResult:
    items = []
    for p in root.rglob('*.entitlements'):
        try:
            d = plistlib.loads(p.read_bytes())
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        items.append({'path': str(p.relative_to(root)),
                      'entitlements': {k: d.get(k) for k in ENT_KEYS if k in d},
                      'all_keys': sorted(map(str, d.keys()))})
    out.write_text(json.dumps(items, indent=2, default=str))
    return ToolResult(facts={'entitlement_files': len(items), 'items': items}, artifacts=[str(out)],
                      limitations=['Entitlements from a signed binary require codesign on macOS; this reads .entitlements files present in the tree.'])
