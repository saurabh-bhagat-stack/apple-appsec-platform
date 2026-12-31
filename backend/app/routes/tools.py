"""Tool-catalog + toolchain routes: catalog listing, Hermes bytecode toolchain register/lookup,
iOS keychain copy commands, and direct per-assessment tool invocation."""
from __future__ import annotations
import json
from pathlib import Path
from fastapi import APIRouter, HTTPException
from backend.app.schemas import HermesRegisterRequest, ToolInvokeRequest
router = APIRouter()

@router.get('/api/tools')
def tool_catalog(): return {'data':catalog()}

@router.post('/api/toolchains/hermes/register')
def hermes_register(x:HermesRegisterRequest):
    cache=DATA/'toolchains'/'hermes';cache.mkdir(parents=True,exist_ok=True);r=hermes_register_toolchain(cache,x.hbc_version,Path(x.hbcdump_path),x.source_ref)
    if r.status!='ok':raise HTTPException(400,r.limitations)
    return {'data':r.model_dump()}

@router.get('/api/toolchains/hermes/{version}')
def hermes_get(version:int):return {'data':hermes_resolve(DATA/'toolchains'/'hermes',version).model_dump()}

@router.get('/api/ios/keychain-copy-commands')
def ios_keychain_copy_commands(destination:str='/var/mobile/kc-snapshot'):
    return {'data':{'commands':keychain_copy_commands(destination),'note':'Run as root on the authorized test iPhone, then SCP all DB/WAL/SHM files together.'}}

@router.post('/api/assessments/{aid}/tools/{tool_name}/invoke')
async def invoke_tool(aid:str,tool_name:str,x:ToolInvokeRequest):
    allowed=True
    if x.target_id:
        with conn() as c:allowed=bool(c.execute("SELECT 1 FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone())
    try:r=await invoke_registered_tool(tool_name,x.arguments,allowed)
    except (ExecutionError,KeyError,TypeError) as e:raise HTTPException(400,str(e))
    path=ASSESS/aid/'evidence'/'raw'/f'{uid("TOOL")}.json';path.write_text(json.dumps(r,indent=2,default=str));eid=uid('EV')
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'tool-{tool_name}',f'{tool_name} execution',str(path),sha256(path),now()))
    emit(aid,'tool.completed',f'{tool_name} completed',{'evidence_id':eid,'fingerprint':r['fingerprint']});return {'data':{'evidence_id':eid,**r}}


# Tool-registry/toolchain helpers live in main (service layer), imported at the bottom.
from backend.app.main import (DATA, ASSESS, conn, now, emit, sha256, uid,   # noqa: E402
                              hermes_resolve, hermes_register_toolchain, keychain_copy_commands,
                              invoke_registered_tool, catalog, ExecutionError)
