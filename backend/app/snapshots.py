from __future__ import annotations
import hashlib,json,os
from pathlib import Path
from backend.app.engine import ToolResult

def file_hash(p:Path):
 h=hashlib.sha256()
 try:
  with p.open('rb') as f:
   for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
  return h.hexdigest()
 except:return None

def snapshot_tree(root:Path,out:Path,max_hash_size=50*1024*1024)->ToolResult:
 rows=[]
 for p in root.rglob('*'):
  try:
   st=p.lstat();rows.append({'path':str(p.relative_to(root)),'kind':'dir' if p.is_dir() else 'file','size':st.st_size,'mode':oct(st.st_mode&0o7777),'uid':st.st_uid,'gid':st.st_gid,'mtime':st.st_mtime,'sha256':file_hash(p) if p.is_file() and st.st_size<=max_hash_size else None})
  except:pass
 out.write_text(json.dumps(rows,indent=2));return ToolResult(facts={'entries':len(rows)},artifacts=[str(out)])

def diff_snapshots(a:Path,b:Path)->ToolResult:
 A={x['path']:x for x in json.loads(a.read_text())};B={x['path']:x for x in json.loads(b.read_text())}
 changed=[]
 for k in set(A)&set(B):
  if any(A[k].get(x)!=B[k].get(x) for x in ('size','mode','uid','gid','sha256')):changed.append({'path':k,'before':A[k],'after':B[k]})
 return ToolResult(facts={'added':[B[k] for k in sorted(set(B)-set(A))],'removed':[A[k] for k in sorted(set(A)-set(B))],'changed':changed})
