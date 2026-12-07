from __future__ import annotations
import asyncio,inspect,hashlib,json
from backend.app.tool_registry import get
class ExecutionError(Exception):pass
async def invoke(name:str,args:dict,allowed_scope:bool=True):
 d,fn=get(name)
 if d.scope_required and not allowed_scope:raise ExecutionError('tool requires confirmed scope')
 fp=hashlib.sha256(json.dumps({'tool':name,'version':d.version,'args':args},sort_keys=True,default=str).encode()).hexdigest()
 try:
  if inspect.iscoroutinefunction(fn):r=await asyncio.wait_for(fn(**args),d.timeout_seconds)
  else:r=await asyncio.wait_for(asyncio.to_thread(fn,**args),d.timeout_seconds)
  return {'fingerprint':fp,'definition':d.__dict__,'result':r.model_dump() if hasattr(r,'model_dump') else r}
 except asyncio.TimeoutError:raise ExecutionError(f'tool timeout after {d.timeout_seconds}s')
