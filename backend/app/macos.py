from __future__ import annotations
import plistlib,shutil,subprocess,json,os
from pathlib import Path
from backend.app.engine import ToolResult

def persistence_graph(root:Path,out:Path)->ToolResult:
    nodes=[]
    for p in root.rglob('*.plist'):
        if any(x in str(p) for x in ('LaunchAgents','LaunchDaemons','Contents/Library/LoginItems')):
            try:
                d=plistlib.loads(p.read_bytes()); nodes.append({'plist':str(p),'label':d.get('Label'),'program':d.get('Program'),'arguments':d.get('ProgramArguments'),'run_at_load':d.get('RunAtLoad'),'keep_alive':d.get('KeepAlive')})
            except:pass
    out.write_text(json.dumps(nodes,indent=2,default=str));return ToolResult(facts={'persistence_items':len(nodes)},artifacts=[str(out)])

def permission_inventory(root:Path,out:Path)->ToolResult:
    rows=[]
    for p in root.rglob('*'):
        try:
            s=p.lstat(); mode=s.st_mode & 0o777
            if mode & 0o022: rows.append({'path':str(p),'mode':oct(mode),'uid':s.st_uid,'gid':s.st_gid,'world_or_group_writable':True})
        except:pass
    out.write_text(json.dumps(rows,indent=2));return ToolResult(facts={'writable_candidates':len(rows)},artifacts=[str(out)],limitations=['Writable candidates require consumer/privilege/behavior validation before finding'])

def config_control_test(path:Path,old_value:str,new_value:str,runner)->ToolResult:
    # Generic controlled mutation primitive. Caller provides deterministic behavior runner.
    before=path.read_bytes(); baseline=runner(); text=before.decode('utf-8','ignore')
    if old_value not in text:return ToolResult(status='blocked',limitations=['old value not present; mutation not performed'])
    try:
        path.write_text(text.replace(old_value,new_value,1)); changed=runner()
    finally:path.write_bytes(before)
    restored=runner();return ToolResult(facts={'baseline':baseline,'mutated':changed,'restored':restored,'behavior_changed':baseline!=changed,'restoration_matches':baseline==restored})
