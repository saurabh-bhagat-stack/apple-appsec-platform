"""MCP server registry routes: register/list/delete, enable toggle, token + token-env, connectivity
test, and the aggregated MCP tool catalog."""
from __future__ import annotations
import os, uuid, json
from fastapi import APIRouter, HTTPException
from backend.app.schemas import McpServerReg, McpTokenUpdate, McpTokenEnv
router = APIRouter()

@router.get('/api/mcp-servers')
def list_mcp_servers():
    with conn() as c:
        rows=c.execute('SELECT * FROM mcp_servers ORDER BY created_at').fetchall()
    return {'data':[_mcp_public(r) for r in rows]}   # never returns the token

@router.post('/api/mcp-servers')
def add_mcp_server(x:McpServerReg):
    if not x.name.strip() or not x.url.strip():raise HTTPException(400,'name and url are required')
    sid=uuid.uuid4().hex
    env=(x.token_env or '').strip()
    tok=x.token or (os.environ.get(env) if env else None)   # explicit token, else seed from the named env var
    h=VAULT.put(tok,'mcp-token') if tok else None           # token only as a vault handle; never persisted/echoed
    with conn() as c:
        c.execute('INSERT INTO mcp_servers(id,name,transport,url,secret_handle,enabled,last_status,tool_count,token_env,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (sid,x.name.strip(),x.transport,x.url.strip(),h,1 if x.enabled else 0,None,None,env,now()))
        r=c.execute('SELECT * FROM mcp_servers WHERE id=?',(sid,)).fetchone()
    return {'data':_mcp_public(r)}

@router.delete('/api/mcp-servers/{sid}')
def delete_mcp_server(sid:str):
    with conn() as c:
        row=c.execute('SELECT secret_handle FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        if row['secret_handle']:VAULT.delete(row['secret_handle'])
        c.execute('DELETE FROM mcp_servers WHERE id=?',(sid,))
    return {'data':{'deleted':True}}

@router.post('/api/mcp-servers/{sid}/toggle')
def toggle_mcp_server(sid:str):
    with conn() as c:
        row=c.execute('SELECT enabled FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        newv=0 if row['enabled'] else 1
        c.execute('UPDATE mcp_servers SET enabled=? WHERE id=?',(newv,sid))
    return {'data':{'enabled':bool(newv)}}

@router.post('/api/mcp-servers/{sid}/token')
def set_mcp_token(sid:str, x:McpTokenUpdate):
    # Re-provision a connector's bearer token into the in-memory vault without
    # creating a duplicate server. The token is never persisted to disk; after a
    # restart it must be re-saved (the vault is cleared). Replaces any old handle.
    if not x.token.strip():raise HTTPException(400,'token is required')
    with conn() as c:
        row=c.execute('SELECT secret_handle FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        if row['secret_handle']:VAULT.delete(row['secret_handle'])
        h=VAULT.put(x.token,'mcp-token')
        c.execute('UPDATE mcp_servers SET secret_handle=? WHERE id=?',(h,sid))
    return {'data':{'ok':True}}

@router.post('/api/mcp-servers/{sid}/token-env')
def set_mcp_token_env(sid:str, x:McpTokenEnv):
    # Bind the connector to an env var that holds its token. Only the var NAME is
    # stored; the token is re-seeded from the environment on every startup. Seed now
    # too (if the var is set) so it works without a restart. Clear by passing ''.
    env=(x.token_env or '').strip()
    with conn() as c:
        row=c.execute('SELECT secret_handle FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        c.execute('UPDATE mcp_servers SET token_env=? WHERE id=?',(env,sid))
        seeded=False
        if env and os.environ.get(env):
            if row['secret_handle']:VAULT.delete(row['secret_handle'])
            h=VAULT.put(os.environ[env],'mcp-token')
            c.execute('UPDATE mcp_servers SET secret_handle=? WHERE id=?',(h,sid))
            seeded=True
    return {'data':{'ok':True,'token_env':env,'seeded':seeded,'env_present':bool(env and os.environ.get(env))}}

@router.post('/api/mcp-servers/{sid}/test')
def test_mcp_server(sid:str):
    from backend.app.mcp_client import probe
    with conn() as c:
        row=c.execute('SELECT url,transport,secret_handle FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
    token=None; token_expired=False
    if row['secret_handle']:
        try:token=VAULT.get(row['secret_handle'])
        except KeyError:token_expired=True   # vault is in-memory; cleared on restart -> re-save the token
    res=probe(row['url'],token=token,transport=row['transport'])
    status='connected' if res.get('ok') else 'failed'
    tools_json=json.dumps(res.get('tools_full')) if res.get('ok') and res.get('tools_full') else None
    with conn() as c:
        if tools_json is not None:
            c.execute('UPDATE mcp_servers SET last_status=?,tool_count=?,tools_json=? WHERE id=?',(status,res.get('tool_count'),tools_json,sid))
        else:
            c.execute('UPDATE mcp_servers SET last_status=?,tool_count=? WHERE id=?',(status,res.get('tool_count'),sid))
    safe={'ok':res.get('ok'),'tool_count':res.get('tool_count'),'server_name':res.get('server_name'),
          'server_version':res.get('server_version'),'protocol':res.get('protocol'),'variant':res.get('variant'),
          'tools':res.get('tools'),'error':res.get('error')}   # token is never echoed back
    if token_expired:safe['note']='token handle expired (server restarted) — re-save the token'
    return {'data':safe}

@router.get('/api/mcp-tools')
def list_mcp_tools():
    return {'data':mcp_tool_catalog()}


# MCP registry/bridge helpers live in main (service layer), imported at the bottom.
from backend.app.main import conn, now, VAULT, _mcp_public, mcp_tool_catalog   # noqa: E402
