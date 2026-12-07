from __future__ import annotations
import json,hashlib,shutil
from pathlib import Path
from backend.app.engine import ToolResult

def register_toolchain(cache:Path,hbc_version:int,hbcdump:Path,source_ref:str)->ToolResult:
    if not hbcdump.exists():return ToolResult(status='blocked',limitations=['hbcdump binary missing'])
    dest=cache/f'hbc-{hbc_version}';dest.mkdir(parents=True,exist_ok=True);target=dest/'hbcdump';shutil.copy2(hbcdump,target);target.chmod(0o755)
    h=hashlib.sha256(target.read_bytes()).hexdigest();meta={'hbc_version':hbc_version,'source_ref':source_ref,'hbcdump':str(target),'sha256':h};(dest/'manifest.json').write_text(json.dumps(meta,indent=2));return ToolResult(facts=meta,artifacts=[str(target),str(dest/'manifest.json')])
def resolve(cache:Path,hbc_version:int)->ToolResult:
    m=cache/f'hbc-{hbc_version}'/'manifest.json'
    if not m.exists():return ToolResult(status='blocked',limitations=[f'HBC {hbc_version} toolchain not cached'])
    meta=json.loads(m.read_text());p=Path(meta['hbcdump']);
    if not p.exists():return ToolResult(status='blocked',limitations=['cached hbcdump missing'])
    actual=hashlib.sha256(p.read_bytes()).hexdigest()
    if actual!=meta['sha256']:return ToolResult(status='blocked',limitations=['cached hbcdump hash mismatch'])
    return ToolResult(facts=meta)
