from __future__ import annotations
import json,re,plistlib
from pathlib import Path
from backend.app.engine import ToolResult

def installer_script_scan(root:Path,out:Path)->ToolResult:
    findings=[]
    patterns={
      'network_download':re.compile(r'\b(curl|wget)\b',re.I),
      'unsafe_tmp':re.compile(r'(/tmp/|mktemp)',re.I),
      'shell_interpreter':re.compile(r'^#!.*(?:sh|bash|zsh|python|perl|ruby)',re.I|re.M),
      'launchctl':re.compile(r'\blaunchctl\b',re.I),
      'sudo_or_root':re.compile(r'\b(sudo|chown\s+root|chmod\s+[467][0-7]{2})\b',re.I),
      'path_dependency':re.compile(r'\bPATH\s*=',re.I),
    }
    for p in root.rglob('*'):
        if not p.is_file() or p.stat().st_size>2_000_000:continue
        if p.name.lower() not in {'preinstall','postinstall','preflight','postflight'} and 'scripts' not in str(p).lower():continue
        text=p.read_text(errors='ignore');hits=[k for k,v in patterns.items() if v.search(text)]
        if hits:findings.append({'path':str(p.relative_to(root)),'hits':hits,'preview':text[:5000]})
    out.write_text(json.dumps(findings,indent=2));return ToolResult(facts={'script_candidates':len(findings),'items':findings},artifacts=[str(out)],limitations=['Pattern hits are candidate evidence only; validate privilege, writable chain and behavioral effect.'])

def launch_plist_graph(root:Path,out:Path)->ToolResult:
    items=[]
    for p in root.rglob('*.plist'):
        try:d=plistlib.loads(p.read_bytes())
        except:continue
        if not isinstance(d,dict):continue
        if 'Label' in d and any(k in d for k in ('Program','ProgramArguments','MachServices')):
            args=d.get('ProgramArguments') or [];exe=d.get('Program') or (args[0] if args else None)
            items.append({'plist':str(p.relative_to(root)),'label':d.get('Label'),'executable':exe,'arguments':args,'run_at_load':d.get('RunAtLoad'),'keep_alive':d.get('KeepAlive'),'mach_services':d.get('MachServices')})
    out.write_text(json.dumps(items,indent=2,default=str));return ToolResult(facts={'persistence_items':len(items),'items':items},artifacts=[str(out)])
