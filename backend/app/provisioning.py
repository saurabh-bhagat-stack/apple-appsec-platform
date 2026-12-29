from __future__ import annotations
import json, plistlib
from pathlib import Path
from backend.app.engine import ToolResult

# embedded.mobileprovision is a CMS/DER blob that wraps an XML plist; the signature is not verified here,
# we just surface the embedded profile metadata (dev/ad-hoc distribution, debuggability, over-broad grants).


def provisioning_profile(root: Path, out: Path) -> ToolResult:
    items = []
    for p in root.rglob('embedded.mobileprovision'):
        try:
            data = p.read_bytes()
            s = data.find(b'<?xml')
            e = data.find(b'</plist>')
            if s < 0 or e < 0:
                continue
            d = plistlib.loads(data[s:e + 8])
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        ent = d.get('Entitlements') or {}
        items.append({'path': str(p.relative_to(root)), 'name': d.get('Name'),
                      'get_task_allow': ent.get('get-task-allow'),
                      'provisions_all_devices': d.get('ProvisionsAllDevices'),
                      'provisioned_device_count': len(d.get('ProvisionedDevices') or []),
                      'expiration': str(d.get('ExpirationDate')) if d.get('ExpirationDate') else None,
                      'keychain_access_groups': ent.get('keychain-access-groups'),
                      'aps_environment': ent.get('aps-environment')})
    out.write_text(json.dumps(items, indent=2, default=str))
    return ToolResult(facts={'profiles': len(items), 'items': items}, artifacts=[str(out)],
                      limitations=['Parsed from the embedded plist; the CMS signature is not verified here.'])
