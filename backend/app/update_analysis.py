from __future__ import annotations
import plistlib,re,json
from pathlib import Path
from backend.app.engine import ToolResult

def detect_updaters(app:Path,out:Path)->ToolResult:
    items=[]
    for p in app.rglob('*'):
        n=p.name.lower()
        if 'sparkle' in n or 'updater' in n or 'update' in n:
            items.append(str(p.relative_to(app)))
    info=app/'Contents/Info.plist'
    feed=None
    if info.exists():
        try:
            d=plistlib.loads(info.read_bytes());feed=d.get('SUFeedURL') or d.get('SUFeedURLForUpdater');pub=d.get('SUPublicEDKey') or d.get('SUPublicDSAKey')
        except:pub=None
    else:pub=None
    obj={'components':items[:1000],'feed_url':feed,'sparkle_public_key_present':bool(pub)};out.write_text(json.dumps(obj,indent=2));return ToolResult(facts=obj,artifacts=[str(out)],limitations=['Updater presence requires package/feed trust and downgrade validation before finding.'])
