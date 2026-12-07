from __future__ import annotations
import json,sqlite3
from pathlib import Path
from backend.app.engine import ToolResult
SENSITIVE_NAMES=('token','secret','password','cookie','session','auth','customer','payment','email','phone')
def scan_text_storage(root:Path,out:Path,max_bytes=10_000_000)->ToolResult:
 hits=[]
 for p in root.rglob('*'):
  if not p.is_file() or p.stat().st_size>max_bytes:continue
  if p.suffix.lower() in {'.png','.jpg','.jpeg','.gif','.pdf','.dylib','.so'}:continue
  try:
   text=p.read_text(errors='ignore')
   matched=[x for x in SENSITIVE_NAMES if x in text.lower() or x in p.name.lower()]
   if matched:hits.append({'path':str(p.relative_to(root)),'keywords':matched,'size':p.stat().st_size})
  except:pass
 out.write_text(json.dumps(hits,indent=2));return ToolResult(facts={'candidate_files':len(hits),'files':hits},artifacts=[str(out)],limitations=['Keyword matches are candidates only; content sensitivity and protection require validation.'])
def sqlite_inventory(root:Path,out:Path)->ToolResult:
 rows=[]
 for p in root.rglob('*'):
  if not p.is_file() or p.suffix.lower() not in {'.db','.sqlite','.sqlite3'}:continue
  try:
   c=sqlite3.connect(f'file:{p}?mode=ro',uri=True);tables=[x[0] for x in c.execute("select name from sqlite_master where type='table'")];rows.append({'path':str(p.relative_to(root)),'tables':tables});c.close()
  except:pass
 out.write_text(json.dumps(rows,indent=2));return ToolResult(facts={'databases':len(rows),'items':rows},artifacts=[str(out)])
