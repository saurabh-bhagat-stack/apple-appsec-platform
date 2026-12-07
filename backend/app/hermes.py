from __future__ import annotations
import json,re,shutil,subprocess
from pathlib import Path
from backend.app.engine import ToolResult

def detect_hbc(bundle:Path)->ToolResult:
    p=bundle/'main.jsbundle'
    if not p.exists(): return ToolResult(status='blocked',limitations=['main.jsbundle not found'])
    b=p.read_bytes()[:64]
    # Hermes bytecode contains a version field in the header; exact parsing varies by release.
    strings=subprocess.run(['strings','-a',str(p)],capture_output=True,text=True).stdout[:500000] if shutil.which('strings') else ''
    guessed=None
    for v in range(80,120):
        if f'Bytecode version: {v}' in strings: guessed=v
    return ToolResult(facts={'bundle':str(p),'size':p.stat().st_size,'hbc_version':guessed,'hermes_indicators':('Hermes' in strings or 'ExpoSecureStore' in strings)},limitations=[] if guessed else ['HBC version not deterministically identified; matching hbcdump toolchain required'])

def find_hbcdump(version:int|None,roots:list[Path])->ToolResult:
    candidates=[]
    for root in roots:
        if not root.exists():continue
        for p in root.rglob('hbcdump'):
            if p.is_file() and p.stat().st_mode & 0o111:candidates.append(str(p))
    chosen=next((x for x in candidates if version and str(version) in x),candidates[0] if candidates else None)
    return ToolResult(status='ok' if chosen else 'blocked',facts={'requested_hbc':version,'hbcdump':chosen,'candidates':candidates[:50]},limitations=[] if chosen else ['No cached hbcdump toolchain found'])

def hbc_strings(hbcdump:Path,bundle:Path,out:Path)->ToolResult:
    try:
        p=subprocess.run([str(hbcdump),'-c','string-storage;quit',str(bundle)],capture_output=True,text=True,timeout=300)
        out.write_text(p.stdout+'\n'+p.stderr)
        return ToolResult(status='ok' if p.returncode==0 else 'error',facts={'returncode':p.returncode,'lines':len(p.stdout.splitlines())},artifacts=[str(out)],limitations=[] if p.returncode==0 else ['hbcdump failed; version mismatch is possible'])
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])
