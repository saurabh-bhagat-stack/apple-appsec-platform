from __future__ import annotations
import asyncio, hashlib, json, os, shutil, sqlite3, subprocess, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.request import Request, urlopen
from fastapi import FastAPI, UploadFile, File, HTTPException, Header
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl
from backend.app import capabilities
from backend.app.redaction import redact_text
# Persistence + core helpers live in db.py (the foundation layer). Re-exported here so the many
# modules and tests that do `from backend.app.main import conn, now, ASSESS, ...` keep working.
from backend.app.db import (ROOT, DATA, DB, ASSESS, EVENTS, _Conn, conn, init_db, _ensure_col,
                            now, uid, rowdict, sha256, emit)
from backend.app.schemas import *  # request bodies (leaf module; see schemas.py)

def detect_type(name):
    n=name.lower()
    for ext,typ,plat in [('.ipa','ipa','ios'),('.pkg','pkg','macos'),('.dmg','dmg','macos'),('.xcarchive','xcarchive','unknown'),('.app','app','unknown'),('.har','har','api'),('.json','json','unknown'),('.zip','zip','unknown')]:
        if n.endswith(ext):return typ,plat
    return 'file','unknown'


app=FastAPI(title='Apple AppSec Platform',version='0.1.0')

from backend.app import providers as _providers
DEFAULT_MODEL_FALLBACK='qwen3-14b:40k'
def cfg_get(key,default=None):
    with conn() as c:r=c.execute('SELECT value FROM app_config WHERE key=?',(key,)).fetchone()
    return r['value'] if r else default
def cfg_set(key,value):
    with conn() as c:c.execute('INSERT OR REPLACE INTO app_config(key,value) VALUES(?,?)',(key,value))
def default_model(): return cfg_get('default_model',DEFAULT_MODEL_FALLBACK)
def default_provider(): return cfg_get('default_provider','ollama')






def _discover_targets(aid):
    """Extract URL candidates from each artifact's bytes -> targets (deduped) + an 'artifact-url-scan'
    evidence row per artifact. No run/scope/checkpoint mutation. Returns count of NEW targets added."""
    import re
    from urllib.parse import urlparse
    with conn() as c: arts=[dict(r) for r in c.execute('SELECT * FROM artifacts WHERE assessment_id=?',(aid,))]
    urls=[]
    for ar in arts:
        pth=Path(ar['path']); out=ASSESS/aid/'evidence'/'raw'/f"{ar['id']}_strings.txt"; data=''
        if pth.stat().st_size<50*1024*1024:
            try:data=pth.read_bytes().decode('utf-8','ignore')
            except:data=''
        found=sorted(set(re.findall(r'https?://[^\s"\'<>]+',data)))[:500]
        urls += [(u,ar['id']) for u in found]
        out.write_text('\n'.join(found),errors='ignore')
        evid=uid('EV')
        with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(evid,aid,'artifact-url-scan',f'{len(found)} URL candidates from {pth.name}',str(out),sha256(out),now()))
        emit(aid,'evidence.created',f'URL scan completed for {pth.name}',{'evidence_id':evid,'count':len(found)})
    new=0
    with conn() as c:
        existing={x[0] for x in c.execute('SELECT url FROM targets WHERE assessment_id=?',(aid,))}
        for u,src in urls:
            if u in existing:continue
            existing.add(u); z=urlparse(u); tid=uid('TGT')
            c.execute('INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source) VALUES(?,?,?,?,?,?,?)',(tid,aid,u,z.hostname or '',z.path or '/','graphql' if 'graphql' in u.lower() else 'http',src))
            new+=1
    return new

def passive_worker(aid,runid):
    try:
        emit(aid,'run.state','Passive analysis started',{'run_id':runid})
        _discover_targets(aid)
        with conn() as c:
            total=c.execute('SELECT COUNT(*) n FROM targets WHERE assessment_id=?',(aid,)).fetchone()['n']
            sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
            authorized=bool(sv) and (sv['scope_version'] or 0)>=1
            # Only stop for a human scope decision when network targets exist AND the engagement
            # was not already authorized up front. No targets, or an already-authorized assessment,
            # proceeds without re-asking.
            need_scope=bool(total) and not authorized
            if need_scope:
                c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('scope_required',now(),aid));c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('paused','WAIT_SCOPE',now(),runid))
            else:
                c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('done','PASSIVE_RECON',now(),runid))
        if need_scope:
            emit(aid,'checkpoint.required','Confirm discovered targets for active testing',{'run_id':runid})
        else:
            emit(aid,'run.state',f'Passive discovery complete — {total} network target(s) found',{'run_id':runid,'count':total})
    except Exception as e:
        with conn() as c:c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('failed',now(),runid))
        emit(aid,'error',str(e),{'run_id':runid})

def static_pass_worker(aid,runid):
    """Background static pass used by auto-analysis on upload: discovery (fast) then deep static
    (exhaustive). Tracked by a run row so the UI can show progress and run-full won't redo it."""
    try:
        emit(aid,'run.state','Static analysis started',{'run_id':runid})
        _discover_targets(aid)
        with conn() as c:total=c.execute('SELECT COUNT(*) n FROM targets WHERE assessment_id=?',(aid,)).fetchone()['n']
        emit(aid,'run.state',f'Discovery complete — {total} target(s); deep static running',{'run_id':runid,'targets':total})
        cand=_deep_static(aid)
        with conn() as c:
            sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
            authorized=bool(sv) and (sv['scope_version'] or 0)>=1
            if not authorized:c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('scope_required',now(),aid))
            c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('done','STATIC_ANALYSIS',now(),runid))
        emit(aid,'run.state',f'Static analysis complete — {total} target(s), {cand} candidate(s)',{'run_id':runid,'targets':total,'candidates':cand})
    except Exception as e:
        with conn() as c:c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('failed',now(),runid))
        emit(aid,'error',f'static analysis failed: {e}',{'run_id':runid})

def _start_static_pass(aid):
    """Kick off the background static pass unless one is already running or there are no artifacts.
    Returns the new run id, or None. Must be called from within the running event loop."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM artifacts WHERE assessment_id=?',(aid,)).fetchone():return None
        if c.execute("SELECT 1 FROM runs WHERE assessment_id=? AND phase='STATIC_ANALYSIS' AND status='running'",(aid,)).fetchone():return None
        rid=uid('RUN');t=now();c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','STATIC_ANALYSIS','Deep static analysis of the build',t,t))
    asyncio.create_task(asyncio.to_thread(static_pass_worker,aid,rid))
    return rid









from backend.app.engine import analyze_artifact, OllamaPentester, PentesterDecision, graphql_introspection
from backend.app.reporting import build_pdf

with conn() as c:
    for sql in [
      "CREATE TABLE IF NOT EXISTS coverage(id TEXT PRIMARY KEY,assessment_id TEXT,control TEXT,status TEXT,evidence_ids TEXT,limitations TEXT)",
      "CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,assessment_id TEXT,format TEXT,path TEXT,sha256 TEXT,created_at TEXT)"]:
        c.execute(sql)


def _deep_static(aid):
    """Deep per-artifact static analysis: evidence + candidate hypotheses + coverage touches + target
    discovery from strings. Returns total candidate count. No run/status mutation (callers own that).
    Synchronous (analyze_artifact is CPU/IO heavy) — run it in a thread from async contexts."""
    from backend.app import static_hypotheses
    with conn() as c:arts=[dict(x) for x in c.execute('SELECT * FROM artifacts WHERE assessment_id=?',(aid,))]
    total_candidates=0
    for ar in arts:
        src=Path(ar['path']); ws=ASSESS/aid/'workspace'/ar['id']; ev=ASSESS/aid/'evidence'/'raw'/ar['id'];results=analyze_artifact(src,ws,ev)
        recorded={}
        for name,res in results.items():
            safe=name.replace(':','_'); out=ev/f'{safe}_result.json';out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(res.model_dump(),indent=2));eid=uid('EV')
            with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,name,f'{name}: {res.status}',str(out),sha256(out),now()))
            emit(aid,'evidence.created',f'{name} completed',{'evidence_id':eid,'facts':res.facts,'limitations':res.limitations})
            recorded[name]=(eid,res)
        # derive CANDIDATE hypotheses (leads, never validated) + coverage touches from the static facts
        hyps,touches=static_hypotheses.derive(recorded)
        total_candidates+=len(hyps)
        created=[]
        with conn() as c:
            seed_coverage(c,aid)
            for h in hyps:
                hid=uid('HYP');req='; '.join(h['facts'].get('required_evidence') or [])
                c.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(hid,aid,h['class'],h['claim'],h['status'],'Candidate from static analysis; required evidence: '+req,now(),now(),json.dumps(h['facts']),json.dumps(h['evidence_ids']),None,h['severity'],h['claim']))
                created.append((hid,h))
            agg={}
            for t in touches:
                cur=agg.setdefault(t['control'],{'status':'reviewed','ev':set(),'lim':set()})
                if t['status']=='in_progress':cur['status']='in_progress'
                cur['ev'].update(t['evidence_ids']);cur['lim'].add(t['limitations'])
            for control,v in agg.items():
                row=c.execute('SELECT evidence_ids FROM coverage WHERE assessment_id=? AND control=?',(aid,control)).fetchone()
                prev=set(json.loads(row['evidence_ids']) if row and row['evidence_ids'] else [])
                c.execute('UPDATE coverage SET status=?,evidence_ids=?,limitations=? WHERE assessment_id=? AND control=?',(v['status'],json.dumps(sorted(prev|v['ev'])),' '.join(sorted(v['lim'])),aid,control))
        for hid,h in created:  # emit outside the write transaction (emit opens its own connection)
            emit(aid,'hypothesis.created',f"{h['class']}: {h['claim']}",{'hypothesis_id':hid,'severity':h['severity'],'status':h['status']})
        sp=ev/'strings.json'
        if sp.exists():
            try:
                from urllib.parse import urlparse
                obj=json.loads(sp.read_text())
                with conn() as c:
                    existing={x[0] for x in c.execute('SELECT url FROM targets WHERE assessment_id=?',(aid,))}
                    for u in obj.get('urls',[]):
                        if u in existing:continue
                        z=urlparse(u);c.execute('INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source) VALUES(?,?,?,?,?,?,?)',(uid('TGT'),aid,u,z.hostname or '',z.path or '/','graphql' if 'graphql' in u.lower() else 'http',ar['id']))
            except:pass
    return total_candidates


def _static_done(aid):
    # Passive always writes an 'artifact-url-scan' evidence row per artifact, so this stays
    # true even after the run's phase moves on (e.g. to WAIT_SCOPE). Keeps _orchestrate from
    # re-running discovery — and re-raising the scope checkpoint — on every Run full assessment.
    with conn() as c:return bool(c.execute("SELECT 1 FROM evidence WHERE assessment_id=? AND kind='artifact-url-scan'",(aid,)).fetchone())

def _run_gate(aid):
    """Current preconditions for the agent run: (has_active_target, has_static_candidate, scope_confirmed, any_target)."""
    with conn() as c:
        active=bool(c.execute("SELECT 1 FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchone())
        cand=bool(c.execute("SELECT 1 FROM hypotheses WHERE assessment_id=? AND target_id IS NULL AND status IN ('discovered','needs_work','unvalidated')",(aid,)).fetchone())
        sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        tg=bool(c.execute('SELECT 1 FROM targets WHERE assessment_id=?',(aid,)).fetchone())
    return active,cand,(bool(sv) and (sv['scope_version'] or 0)>=1),tg

def _auto_scope(aid):
    """Apply a pre-authorized host allowlist to discovered targets: matching hosts -> active, others -> excluded.
    No-op without an allowlist, so a static/artifact-only pre-authorization never activates a network target."""
    with conn() as c:
        row=c.execute('SELECT scope_hosts FROM assessments WHERE id=?',(aid,)).fetchone()
        hosts=[]
        if row and row['scope_hosts']:
            try:hosts=[h.lower() for h in json.loads(row['scope_hosts']) if h]
            except Exception:hosts=[]
        if not hosts:return 0
        n=0
        for tgt in c.execute('SELECT id,host FROM targets WHERE assessment_id=?',(aid,)).fetchall():
            h=(tgt['host'] or '').lower()
            match=any(h==e or h.endswith('.'+e) for e in hosts)
            c.execute('UPDATE targets SET decision=? WHERE id=?',('active' if match else 'excluded',tgt['id']))
            n+=1 if match else 0
    emit(aid,'scope.confirmed',f'Auto-scoped {n} discovered target(s) active from the pre-authorized host allowlist',{'hosts':hosts,'active':n})
    return n

from backend.app import pipeline as _pipeline

def _effective_mode(aid):
    """The assessment's current mode after any bypass fall-through (effective_mode), falling back to the
    chosen mode, then '' (legacy → full pipeline). Read fresh so a mid-run mode drop is honoured."""
    with conn() as c:r=c.execute('SELECT mode,effective_mode FROM assessments WHERE id=?',(aid,)).fetchone()
    return (r['effective_mode'] or r['mode'] or '') if r else ''

def _tool_meta(name):
    for d in catalog():
        if d['name']==name:return (d.get('privilege') or ''),bool(d.get('network'))
    return '',False

def _tool_allowed_in_mode(aid,name):
    """Pipeline-stage gate: a tool may run only if its stage is in the assessment's effective mode."""
    pv,nw=_tool_meta(name);return _pipeline.tool_allowed(name,_effective_mode(aid),pv,nw)

def _emit_pipeline_plan(aid,mode,eff):
    stages=_pipeline.plan(mode,eff)
    label=' → '.join(s['stage']+('' if s['status']=='enabled' else f"({s['status']})") for s in stages)
    emit(aid,'pipeline.plan',f'Pipeline ({eff or "all"} mode): {label}',{'mode':mode,'effective_mode':eff,'stages':stages})





from backend.app import ledger as _ledger






# --- v0.3 validation, tool catalog, coverage and richer run controls ---
from backend.app.tool_registry import ToolDefinition, register, catalog
from backend.app.validation import evaluate_hypothesis
from backend.app.engine import safe_extract_zip, parse_plists, extract_strings, macho_analyze
from backend.app.apple_tools import mac_pkg_expand, mac_dmg_inventory, device_ssh_profile
register(ToolDefinition('safe_extract','1.0','Safely extract ZIP/IPA archives'),safe_extract_zip)
register(ToolDefinition('plist_parse','1.0','Parse plist inventory'),parse_plists)
register(ToolDefinition('strings_extract','1.0','Extract endpoints and security candidates'),extract_strings)
from backend.app import research as _research
from backend.app.research import web_search as _web_search_fn
register(ToolDefinition('web_search','1.0','Research an identifier (library/SDK/key-type/entitlement/technique/CVE) on the web to resolve a candidate. Identifier-only: pass typed_arguments.query as a generic name or question; NEVER pass key values, app strings, secrets, URLs, hosts or bundle ids (they are refused). Use it to close a knowledge-gap candidate instead of a human checkpoint.',True,False,'research','read_only',20),_web_search_fn)
register(ToolDefinition('macho_analyze','1.0','Analyze Mach-O files'),macho_analyze)
register(ToolDefinition('graphql_introspection','1.0','Run GraphQL introspection',True,True),graphql_introspection)
register(ToolDefinition('mac_pkg_expand','1.0','Expand macOS package'),mac_pkg_expand)
register(ToolDefinition('mac_dmg_inventory','1.0','Mount and inventory DMG'),mac_dmg_inventory)
register(ToolDefinition('ios_ssh_profile','1.0','Discover jailbroken iOS SSH profile',False,False,'device_mobile'),device_ssh_profile)







from backend.app.hermes import detect_hbc,find_hbcdump,hbc_strings
from backend.app.device import locate_ios_containers,filesystem_snapshot,compare_manifests,read_storage_item,storage_inventory
from backend.app.macos import persistence_graph,permission_inventory
register(ToolDefinition('hermes_detect','1.0','Detect Hermes/HBC bundle'),detect_hbc)
register(ToolDefinition('hermes_find_toolchain','1.0','Find cached hbcdump toolchain'),find_hbcdump)
from backend.app.ios_dynamic import frida_enumerate_apps,frida_run_script,frida_recipe
register(ToolDefinition('frida_enumerate_apps','1.0','List installed apps via Frida (device)',False,False,'device_mobile','read_only'),frida_enumerate_apps)
register(ToolDefinition('frida_run_script','1.0','Run an instrumentation script via Frida (device)',False,False,'device_mobile','non_idempotent_mutation'),frida_run_script)
register(ToolDefinition('frida_recipe','1.0','Run a baseline Frida recipe: keychain_dump/nsuserdefaults_dump/ssl_unpin/jb_bypass',False,False,'device_mobile','non_idempotent_mutation'),frida_recipe)
register(ToolDefinition('ios_locate_containers','1.0','Locate iOS containers',False,False,'device_mobile'),locate_ios_containers)
register(ToolDefinition('ios_filesystem_snapshot','1.0','Capture iOS filesystem manifest',False,False,'device_mobile'),filesystem_snapshot)
register(ToolDefinition('ios_storage_inventory','1.0','Enumerate the app Data container and scan readable files for sensitive data (device)',False,False,'device_mobile','read_only'),storage_inventory)
register(ToolDefinition('ios_read_storage_item','1.0','Read one file from the app Data container and scan it for sensitive data (device)',False,False,'device_mobile','read_only'),read_storage_item)
register(ToolDefinition('snapshot_compare','1.0','Compare state manifests'),compare_manifests)
register(ToolDefinition('mac_persistence_graph','1.0','Analyze macOS persistence graph'),persistence_graph)
register(ToolDefinition('mac_permission_inventory','1.0','Inventory writable macOS paths'),permission_inventory)


from backend.app.keychain import inspect_snapshot
from backend.app.coverage import seed_coverage
register(ToolDefinition('keychain_inspect_snapshot','1.0','Inspect copied Keychain DB/WAL/SHM metadata'),inspect_snapshot)





from backend.app.graph_runtime import GraphState,next_phase
from backend.app.request_templates import parse_raw_http
from backend.app.secrets import VAULT
from backend.app.budgets import Budget,Usage,check

with conn() as c:
    for sql in [
      "CREATE TABLE IF NOT EXISTS graph_states(run_id TEXT PRIMARY KEY,assessment_id TEXT,state_json TEXT,updated_at TEXT)",
      "CREATE TABLE IF NOT EXISTS request_templates(id TEXT PRIMARY KEY,assessment_id TEXT,method TEXT,url TEXT,headers TEXT,body TEXT,secret_handles TEXT,created_at TEXT)",
      "CREATE TABLE IF NOT EXISTS checkpoints(id TEXT PRIMARY KEY,assessment_id TEXT,run_id TEXT,hypothesis_id TEXT,kind TEXT,title TEXT,instructions TEXT,status TEXT,created_at TEXT,updated_at TEXT)",
      "CREATE TABLE IF NOT EXISTS devices(assessment_id TEXT PRIMARY KEY,host TEXT,ssh_user TEXT,secret_handle TEXT,bundle_id TEXT,created_at TEXT)",
      "CREATE TABLE IF NOT EXISTS mcp_servers(id TEXT PRIMARY KEY,name TEXT,transport TEXT,url TEXT,secret_handle TEXT,enabled INTEGER,last_status TEXT,tool_count INTEGER,created_at TEXT)"]:
        c.execute(sql)
with conn() as c:
    _ensure_col(c,'mcp_servers','tools_json','TEXT')   # cached tools/list (names+schemas) from the last test
    _ensure_col(c,'mcp_servers','token_env','TEXT')    # name of an env var to seed the token from on startup (value never stored)

def _seed_mcp_tokens_from_env():
    # The vault is in-memory and cleared on every restart, so stored secret_handles
    # are stale at boot. For connectors that name an env var in token_env, re-seed the
    # vault from the live environment. Only the env var NAME is persisted, never the token.
    seeded=[]
    with conn() as c:
        rows=c.execute('SELECT id,token_env,secret_handle FROM mcp_servers').fetchall()
        for r in rows:
            env=(r['token_env'] or '').strip()
            if not env:continue
            val=os.environ.get(env)
            if not val:continue
            if r['secret_handle']:VAULT.delete(r['secret_handle'])
            h=VAULT.put(val,'mcp-token')
            c.execute('UPDATE mcp_servers SET secret_handle=? WHERE id=?',(h,r['id']))
            seeded.append(r['id'])
    return seeded
_seed_mcp_tokens_from_env()

# ---------- Phase 0: device registration + environment readiness (preflight) ----------
import socket as _socket
from backend.app import preflight as _pf
from backend.app.device import ssh_password_exec as _ssh_pw






# ---------- bypass-failure handling: a working defense is a finding + a reason to fall to the mode below ----------
from backend.app import bypass as _bypass

def apply_bypass_failure(aid,kind,c):
    """Record the defense finding + coverage gap and drop the assessment's effective mode (DB writes only;
    the caller emits afterwards, outside the write transaction). Idempotent per bypass kind. Returns a
    summary dict, or None when the kind/assessment is unknown."""
    sp=_bypass.spec(kind)
    row=c.execute('SELECT mode,effective_mode FROM assessments WHERE id=?',(aid,)).fetchone()
    if not sp or not row:return None
    cur=(row['effective_mode'] or row['mode'] or 'full_live');new=_bypass.drop_mode(cur,sp['drop_to'])
    title,sev,klass,desc=sp['finding'];fid=f'FND-{klass}-{aid}'
    created=not c.execute('SELECT 1 FROM findings WHERE id=?',(fid,)).fetchone()
    if created:c.execute('INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)',(fid,aid,title,sev,'validated',desc,'[]',now()))
    ctrl,lim=sp['coverage'];crow=c.execute('SELECT status,limitations FROM coverage WHERE assessment_id=? AND control=?',(aid,ctrl)).fetchone()
    if crow:
        prev=crow['limitations'] or '';newlim=prev if lim in prev else (prev+(' ' if prev else '')+lim)
        status='limited' if (crow['status'] or 'untested')=='untested' else crow['status']
        c.execute('UPDATE coverage SET status=?,limitations=? WHERE assessment_id=? AND control=?',(status,newlim,aid,ctrl))
    else:
        c.execute('INSERT INTO coverage VALUES(?,?,?,?,?,?)',(uid('COV'),aid,ctrl,'limited','[]',lim))
    if new!=cur:c.execute('UPDATE assessments SET effective_mode=?,updated_at=? WHERE id=?',(new,now(),aid))
    return {'kind':kind,'finding_id':fid,'finding_created':created,'control':ctrl,'from_mode':cur,'effective_mode':new,'dropped':new!=cur}

def _maybe_bypass_fallthrough(aid,tool_name,args,result):
    """Called after every tool run in the loop: if a baseline bypass recipe failed, fall through."""
    kind=_bypass.classify(tool_name,args,result)
    if not kind:return
    with conn() as c:summ=apply_bypass_failure(aid,kind,c)
    if summ:emit(aid,'bypass.fallthrough',f"{kind}: "+(f"dropped to {summ['effective_mode']}" if summ['dropped'] else 'recorded (no mode change)'),summ)


# ---------- Stage 1: MCP server registry (configure external MCP connectors from the UI) ----------

def _mcp_public(r):
    env=(r['token_env'] or '') if 'token_env' in r.keys() else ''
    return {'id':r['id'],'name':r['name'],'transport':r['transport'],'url':r['url'],
            'enabled':bool(r['enabled']),'has_token':bool(r['secret_handle']),'token_env':env,
            'last_status':r['last_status'],'tool_count':r['tool_count']}








# ---------- Stage 2: expose enabled MCP servers' tools to the agent via a gated bridge tool ----------
import functools as _functools
from backend.app.tool_registry import register as _register_tool, ToolDefinition as _ToolDef
from backend.app import mcp_bridge as _mcp_bridge

def _mcp_resolve(server:str):
    """Resolve an ENABLED mcp server by name or id -> (url, token, transport). Token from the vault."""
    with conn() as c:
        row=c.execute('SELECT url,transport,secret_handle,enabled FROM mcp_servers WHERE (name=? OR id=?) AND enabled=1 ORDER BY created_at DESC LIMIT 1',(server,server)).fetchone()
    if not row:return None
    token=None
    if row['secret_handle']:
        try:token=VAULT.get(row['secret_handle'])
        except KeyError:token=None
    return (row['url'],token,row['transport'])

# one bridge tool; privilege 'mcp' gates it to MCP-authorizing profiles; mutations are possible (active scan)
_register_tool(_ToolDef('mcp_call','1.0','Invoke a tool on a registered MCP server (e.g. Burp scan/send/proxy-history)',False,False,'mcp','non_idempotent_mutation'),
               _functools.partial(_mcp_bridge.mcp_call,resolver=_mcp_resolve))

def mcp_tool_catalog(full=False):
    """Enabled MCP servers and their cached tools, for the UI (names/descriptions) and the agent context
    (full=True also lists each tool's input property names so the model can form arguments)."""
    out=[]
    with conn() as c:
        rows=c.execute('SELECT name,url,tools_json,enabled,last_status FROM mcp_servers WHERE enabled=1 ORDER BY created_at').fetchall()
    for r in rows:
        tools=[]
        if r['tools_json']:
            try:tools=json.loads(r['tools_json'])
            except Exception:tools=[]
        items=[]
        for t in tools:
            item={'name':t.get('name'),'description':t.get('description')}
            if full:
                sch=t.get('input_schema') or {}
                item['input']=sorted((sch.get('properties') or {}).keys()) if isinstance(sch,dict) else []
                item['required']=sch.get('required') if isinstance(sch,dict) else None
            items.append(item)
        entry={'server':r['name'],'last_status':r['last_status'],'tools':items}
        if not full:entry['url']=r['url']
        out.append(entry)
    return out


def _pf_port_free(port):
    try:s=_socket.socket();s.settimeout(0.3);r=s.connect_ex(('127.0.0.1',int(port)));s.close();return r!=0
    except Exception:return True

def _pf_frida_host():
    # The runtime tools use the Python frida BINDINGS (import frida), not the CLI, so report those first —
    # the CLI may be absent from the server's PATH even when the bindings (and the device) work fine.
    try:
        import frida;return getattr(frida,'__version__',None) or 'installed'
    except Exception:pass
    if not shutil.which('frida'):return None
    try:return (subprocess.run(['frida','--version'],capture_output=True,text=True,timeout=8).stdout or '').strip() or None
    except Exception:return None

def _pf_ollama_models():
    from urllib.request import urlopen
    try:
        with urlopen(os.getenv('OLLAMA_URL','http://127.0.0.1:11434').rstrip('/')+'/api/tags',timeout=3) as r:
            return [m.get('name') for m in json.loads(r.read().decode()).get('models',[])]
    except Exception:return None

def _pf_model_smoke(model):
    from urllib.request import Request,urlopen
    from backend.app.engine import parse_decision
    try:
        body=json.dumps({'model':model,'prompt':'Return ONLY one JSON object: {"action":"finish_phase"}','stream':False,'format':'json','options':{'temperature':0}}).encode()
        req=Request(os.getenv('OLLAMA_URL','http://127.0.0.1:11434').rstrip('/')+'/api/generate',data=body,headers={'content-type':'application/json'})
        with urlopen(req,timeout=40) as r:resp=json.loads(r.read().decode()).get('response','')
        parse_decision(resp);return True,''
    except Exception as e:return False,str(e)

def _pf_reachable(url):
    import urllib.error
    from urllib.request import urlopen
    try:
        with urlopen(url,timeout=2):return True
    except urllib.error.HTTPError:return True          # something is listening (auth/404) -> reachable
    except Exception:return False

def _pf_usb_ids():
    ids=[]
    if shutil.which('idevice_id'):
        try:ids=[x for x in (subprocess.run(['idevice_id','-l'],capture_output=True,text=True,timeout=5).stdout or '').split() if x.strip()]
        except Exception:ids=[]
    if ids:return ids
    # fall back to the frida bindings (what the device tools actually use) so a USB device still shows
    try:
        import frida
        d=frida.get_usb_device(timeout=3)
        return [getattr(d,'id',None) or 'usb']
    except Exception:
        return ids or None

def _pf_gather_device(host,user,pw,bundle):
    out={'device_registered':True,'device_who':f'{user}@{host}','bundle':bundle or ''}
    so,rc,err=_ssh_pw(host,user,pw,'echo ok; test -d /var/jb && echo ROOTLESS || echo ROOTFUL')
    out['ssh_ok']=(not err and 'ok' in so);out['ssh_err']=err or ''
    if not out['ssh_ok']:out['app_listable']=False;return out
    out['jb_kind']='rootless' if 'ROOTLESS' in so else 'rootful';out['jb_prefix']='/var/jb' if 'ROOTLESS' in so else ''
    ids,_,_=_ssh_pw(host,user,pw,"echo M:$(sysctl -n hw.machine 2>/dev/null);echo V:$(sysctl -n kern.osproductversion 2>/dev/null);echo N:$(scutil --get ComputerName 2>/dev/null || hostname 2>/dev/null)")
    for ln in (ids or '').splitlines():
        ln=ln.strip()
        if ln.startswith('M:'):out['dev_model']=ln[2:].strip() or None
        elif ln.startswith('V:'):out['dev_ios']=ln[2:].strip() or None
        elif ln.startswith('N:'):out['dev_name']=ln[2:].strip() or None
    fv,_,_=_ssh_pw(host,user,pw,(out['jb_prefix'] or '')+'/usr/sbin/frida-server --version 2>/dev/null || frida-server --version 2>/dev/null')
    out['frida_device']=(fv.strip() or None);out['app_listable']=True;present=None
    if bundle:
        try:
            r=subprocess.run(['frida-ps','-Uai'],capture_output=True,text=True,timeout=12)
            if r.returncode==0 and r.stdout:present=(bundle in r.stdout)
        except Exception:present=None
        if present is None:
            ao,_,_=_ssh_pw(host,user,pw,f'grep -rl {bundle!r} /private/var/mobile/Containers/Data/Application/*/.com.apple.mobile_container_manager.metadata.plist 2>/dev/null | head -1')
            present=bool(ao.strip())
    out['app_present']=present
    return out

def gather_preflight(aid):
    with conn() as c:
        a=c.execute('SELECT model FROM assessments WHERE id=?',(aid,)).fetchone()
        dev=c.execute('SELECT * FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    model=(a['model'] if a and a['model'] else 'qwen3-14b:40k')
    free_gb=None;writable=True
    try:
        os.makedirs(DATA,exist_ok=True);t=DATA/'.pf_write';t.write_text('ok');t.unlink()
        st=os.statvfs(str(DATA));free_gb=st.f_bavail*st.f_frsize/1e9
    except Exception:writable=False
    models=_pf_ollama_models();smoke_ok,smoke_err=None,''
    if models is not None and (model in models or any(n.split(':')[0]==model.split(':')[0] for n in models)):
        smoke_ok,smoke_err=_pf_model_smoke(model)
    burp=os.getenv('BURP_MCP_URL','http://127.0.0.1:9876')
    p={'data_dir':str(DATA),'free_gb':free_gb,'writable':writable,'model':model,'ollama_models':models,
       'model_smoke':smoke_ok,'model_smoke_err':smoke_err,'frida_host':_pf_frida_host(),
       'mitm_installed':bool(shutil.which('mitmdump')),'mitm_port':8080,'mitm_port_free':_pf_port_free(8080),
       'burp_endpoint':burp,'burp_reachable':_pf_reachable(burp),'usb_ids':_pf_usb_ids()}
    if dev:
        try:pw=VAULT.get(dev['secret_handle'])
        except Exception:pw=None
        if pw is not None:p.update(_pf_gather_device(dev['host'],dev['ssh_user'],pw,dev['bundle_id']))
        else:p.update({'device_registered':True,'ssh_ok':False,'ssh_err':'device credential expired; re-register the device','app_listable':False})
    return p

def _pf_identity(p):
    return {'model':p.get('dev_model'),'ios':p.get('dev_ios'),'name':p.get('dev_name'),'udid':(p.get('usb_ids') or [None])[0]}

def _heal_start_frida(host,user,pw,prefix):
    """Start frida-server on the device (idempotent — if already up, grep still finds it). Returns (ok, detail)."""
    cmd=f"nohup {prefix}/usr/sbin/frida-server >/dev/null 2>&1 & sleep 1; ps ax 2>/dev/null | grep -c '[f]rida-server'"
    so,rc,err=_ssh_pw(host,user,pw,cmd)
    try:running=any(int(x.strip())>0 for x in (so or '').splitlines() if x.strip().isdigit())
    except Exception:running=False
    return running,('frida-server is running' if running else (err or 'frida-server did not start — confirm it is installed on the device (Sileo/Cydia)'))

_HEAL_EXEC={'start_frida_server':_heal_start_frida}










from backend.app.api_testing import parameter_probe,graphql_operations,PAYLOADS
register(ToolDefinition('http_parameter_probe','1.0','Run bounded parameter payload probes',True,True,side_effect_class='read_only'),parameter_probe)
register(ToolDefinition('graphql_operation_catalog','1.0','Catalog GraphQL operations from schema'),graphql_operations)




from backend.app.findings import correlate_hypotheses,severity_for
from backend.app.curl_export import to_curl
from backend.app.hypothesis_rules import classify_observation
from backend.app.snapshots import snapshot_tree,diff_snapshots
register(ToolDefinition('snapshot_tree','1.0','Capture local filesystem snapshot'),snapshot_tree)
register(ToolDefinition('snapshot_diff','1.0','Compare local filesystem snapshots'),diff_snapshots)







from backend.app.importers import import_har,import_postman,import_openapi
from backend.app.archive import export_assessment
from backend.app.tls_cors import cors_check,tls_certificate
from backend.app.reporting_v2 import build_full_report
register(ToolDefinition('import_har','1.0','Import HAR request inventory'),import_har)
register(ToolDefinition('import_postman','1.0','Import Postman collection'),import_postman)
register(ToolDefinition('import_openapi','1.0','Import OpenAPI schema'),import_openapi)
register(ToolDefinition('cors_check','1.0','Run CORS preflight check',True,True),cors_check)
register(ToolDefinition('tls_certificate','1.0','Inspect TLS certificate',True,True),tls_certificate)







from backend.app.ios_runtime import keychain_copy_commands,validate_keychain_set
from backend.app.hermes_cache import register_toolchain as hermes_register_toolchain,resolve as hermes_resolve
from backend.app.agent_runtime import AgentRuntime





from backend.app.recovery import recover_interrupted
from backend.app.checkpoints import ios_login_checkpoint,mac_install_checkpoint
from backend.app.provider_checks import google_maps_geocode_key,firebase_auth_config
register(ToolDefinition('google_maps_key_check','1.0','Validate tested Google Maps API key behavior',True,True),google_maps_geocode_key)
register(ToolDefinition('firebase_auth_config_check','1.0','Validate tested Firebase Identity Toolkit configuration',True,True),firebase_auth_config)






from backend.app.package_analysis import installer_script_scan,launch_plist_graph
from backend.app.privacy import privacy_manifest,usage_descriptions
from backend.app.update_analysis import detect_updaters
register(ToolDefinition('mac_installer_script_scan','1.0','Analyze installer scripts'),installer_script_scan)
register(ToolDefinition('mac_launch_plist_graph','1.0','Build launch persistence graph'),launch_plist_graph)
register(ToolDefinition('privacy_manifest','1.0','Parse Apple privacy manifest'),privacy_manifest)
register(ToolDefinition('usage_descriptions','1.0','Map usage descriptions'),usage_descriptions)
register(ToolDefinition('mac_update_detect','1.0','Detect updater mechanisms'),detect_updaters)
from backend.app.entitlements import entitlements_scan
from backend.app.secret_scan import secret_material_scan
register(ToolDefinition('entitlements_scan','1.0','Scan .entitlements for over-broad grants'),entitlements_scan)
register(ToolDefinition('embedded_secret_scan','1.0','Scan the tree for high-signal secret material'),secret_material_scan)
from backend.app.provisioning import provisioning_profile
register(ToolDefinition('provisioning_profile','1.0','Parse embedded.mobileprovision metadata'),provisioning_profile)


from backend.app.state_machine import validate_state
from backend.app.local_checks import scan_text_storage,sqlite_inventory
from backend.app.tool_executor import invoke as invoke_registered_tool,ExecutionError
register(ToolDefinition('storage_candidate_scan','1.0','Find local sensitive-storage candidates'),scan_text_storage)
register(ToolDefinition('sqlite_inventory','1.0','Inventory application SQLite databases'),sqlite_inventory)



# --- autonomous multi-phase agent loop (budgeted, hypothesis-driven, scope-enforced) ---
from backend.app import tool_schemas

from backend.app.frida_engine import DeviceSession,RealFridaEngine

def _device_session(aid):
    """Build a server-owned DeviceSession from the assessment's registered device (host/user/bundle +
    vault password). Returns None when no device is registered or the credential has expired. The
    password is read from the vault here and never passed through the model."""
    with conn() as c:d=c.execute('SELECT host,ssh_user,secret_handle,bundle_id FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    if not d:return None
    try:pw=VAULT.get(d['secret_handle'])
    except Exception:return None
    return DeviceSession(host=d['host'],user=d['ssh_user'],password=pw,bundle_id=d['bundle_id'],jb_prefix='/var/jb',transport='usb')

def _build_device_args(name,model_args,aid):
    """Validate the model's args for a device tool, then inject the SERVER-OWNED connection params
    (Frida engine / SSH host+user+password / bundle id / evidence out-path) from the registered device."""
    margs=tool_schemas.build_device_model_args(name,model_args)
    sess=_device_session(aid) if aid else None
    if sess is None:
        raise ExecutionError('no authorized device registered for this assessment — register a device (POST /device) before running a device tool')
    inject={}
    if name in ('frida_enumerate_apps','frida_recipe','frida_run_script'):
        inject['engine']=RealFridaEngine(sess)
        if name!='frida_enumerate_apps':
            if not sess.bundle_id:raise ExecutionError('device bundle_id unknown; set it when registering the device')
            margs.setdefault('target',sess.bundle_id)
    if name in ('ios_locate_containers','ios_filesystem_snapshot','ios_read_storage_item','ios_storage_inventory'):
        inject.update({'host':sess.host,'user':sess.user,'password':sess.password})
    if name in ('ios_locate_containers','ios_read_storage_item','ios_storage_inventory'):
        inject['bundle_id']=sess.bundle_id
    if name in ('ios_filesystem_snapshot','ios_read_storage_item','ios_storage_inventory'):
        p=ASSESS/aid/'evidence'/'raw'/f'{uid("DEV")}.json';p.parent.mkdir(parents=True,exist_ok=True);inject['out']=p
    return {**margs,**inject}

def resolve_args(d,target,transport,aid=None):
    """Build the tool's kwargs from the model's typed_arguments.
    SECRET-* handles are swapped for their vault values first. For network tools the
    per-tool schema validates the model's args and then injects server-owned connection
    params (url/proxy/verify); for device tools the schema validates the model's args and
    then injects the server-owned device session (engine/host/user/password/out), so the
    model can never escape the confirmed target host/device or pass a kwarg the tool rejects."""
    args=dict(d.typed_arguments or {})
    for k,v in list(args.items()):
        if isinstance(v,str) and v.startswith('SECRET-'):
            try:args[k]=VAULT.get(v)
            except KeyError:pass
    name=d.tool_name or ''
    if tool_schemas.is_network_tool(name):
        return tool_schemas.build_network_args(name,args,target,transport)
    if tool_schemas.is_device_tool(name):
        return _build_device_args(name,args,aid)
    return args

_MCP_CALL_ARGSPEC={'server':{'type':'str','required':True},'tool':{'type':'str','required':True},'arguments':{'type':'dict','required':False,'default':{}}}
def _arg_spec(name):
    return _MCP_CALL_ARGSPEC if name=='mcp_call' else tool_schemas.model_arg_spec(name)
def _tools_block(tools):
    return [{'name':t['name'],'description':t['description'],'side_effect_class':t['side_effect_class'],'args':_arg_spec(t['name'])} for t in tools]
def _mcp_block(tools):
    """When mcp_call is offered, give the model the callable (server,tool) catalog so it can target it."""
    if not any(t['name']=='mcp_call' for t in tools):return None
    return mcp_tool_catalog(full=True) or None

def _digest_result(name,result):
    """Compact, redacted digest of a tool result so the model can reason from what the tool actually
    returned (not merely that it ran) and chain its next step on it. Reads the ToolResult shape
    (status/facts/limitations) and falls back to stringifying any other dict."""
    r=result if isinstance(result,dict) else {'value':result}
    facts=r.get('facts') if isinstance(r.get('facts'),dict) else ({} if isinstance(r.get('facts'),(list,str,int,float)) else {k:v for k,v in r.items() if k not in ('status','limitations','artifacts')})
    key=redact_text(json.dumps(facts,default=str))[:1600]
    lim=[redact_text(str(x))[:300] for x in (r.get('limitations') or [])][:6]
    return {'tool':name,'status':r.get('status','ok'),'key_facts':key,'limitations':lim}

def _record_observation(state,name,d,result):
    """Append a redacted digest to the rolling recent_observations and the current-objective chain, so
    the next model turn can see — and build on — what this tool produced."""
    dig=_digest_result(name,result);dig['objective']=(d.objective or '')[:160]
    state.recent_observations=((state.recent_observations or [])+[dig])[-8:]
    chain=state.chain or []
    chain.append({'step':len(chain)+1,'kind':'tool','tool':name,'why':(d.concise_reason or d.objective or '')[:160],'status':dig['status'],'key_facts':dig['key_facts'][:700]})
    state.chain=chain[-14:]

def _record_reason(state,action,d):
    """Record a reasoning step (hypothesis update/close) in the current-objective chain."""
    chain=state.chain or []
    chain.append({'step':len(chain)+1,'kind':'reason','action':action,'why':(d.evidence_interpretation or d.concise_reason or d.objective or '')[:200]})
    state.chain=chain[-14:]

def assemble_context(c,a,target,state,usage,profile):
    open_h=[{'id':r['id'],'class':r['class'],'claim':r['claim'],'status':r['status']} for r in c.execute("SELECT id,class,claim,status FROM hypotheses WHERE assessment_id=? AND status IN ('open','discovered','needs_work','unvalidated')",(a['id'],))]
    ev=[redact_text(r['summary'] or '') for r in c.execute('SELECT summary FROM evidence WHERE assessment_id=? ORDER BY created_at DESC LIMIT 15',(a['id'],))]
    gaps=[r['control'] for r in c.execute("SELECT control FROM coverage WHERE assessment_id=? AND status='untested'",(a['id'],))]
    tools=capabilities.tools_for(target['kind'],profile)
    return {'application_profile':{'environment':a['environment']},'confirmed_target':{'id':target['id'],'url':target['url'],'host':target['host'],'kind':target['kind']},'open_hypotheses':open_h,'recent_evidence':ev,'recent_observations':(state.recent_observations or [])[-6:],'chain_so_far':(state.chain or []),'coverage_gaps':gaps,'allowed_tools':_tools_block(tools),'mcp_tools':_mcp_block(tools),'previous_attempts':(state.completed_tool_fingerprints or [])[-20:],'remaining_budget':(usage.__dict__ if usage else {})}

def _hyp_dicts(rows):
    out=[]
    for r in rows:
        h=dict(r);h['facts']=json.loads(h['facts']) if h.get('facts') else {};h['evidence_ids']=json.loads(h['evidence_ids']) if h.get('evidence_ids') else [];out.append(h)
    return out

def assemble_candidate_context(c,a,cand,state,usage,profile):
    facts=json.loads(cand['facts']) if cand.get('facts') else {}
    ev=[redact_text(r['summary'] or '') for r in c.execute('SELECT summary FROM evidence WHERE assessment_id=? ORDER BY created_at DESC LIMIT 15',(a['id'],))]
    gaps=[r['control'] for r in c.execute("SELECT control FROM coverage WHERE assessment_id=? AND status='untested'",(a['id'],))]
    tools=capabilities.tools_for('artifact',profile)   # static/device tools + web_search (target network tools stay target-only)
    return {'mode':'validate_candidate','application_profile':{'environment':a['environment']},
      'candidate':{'id':cand['id'],'class':cand['class'],'claim':cand['claim'],'required_evidence':facts.get('required_evidence'),'observation':facts.get('observation'),'severity':cand['severity']},
      'instruction':'Try to produce this candidate\'s required_evidence with an allowed tool, then update_hypothesis using the SAME hypothesis_id and set facts.reproduction, facts.confirmed_impact, facts.realistic_attacker_path, facts.client_reproducible (and facts.impact) once demonstrated. If the candidate hinges on a KNOWLEDGE gap (what an SDK/library/key-type/entitlement/scheme/CVE is or whether it is dangerous), use web_search with an identifier-only query (never values, app strings, secrets, URLs, hosts or bundle ids) and resolve it from the results. If validation genuinely needs a device, runtime state or human action no allowed tool can produce, request a human_checkpoint. If it is expected behavior or not a real issue, close_hypothesis.',
      'open_hypotheses':[{'id':r['id'],'class':r['class'],'claim':r['claim'],'status':r['status']} for r in c.execute("SELECT id,class,claim,status FROM hypotheses WHERE assessment_id=? AND status IN ('open','discovered','needs_work','unvalidated')",(a['id'],))],
      'recent_evidence':ev,'recent_observations':(state.recent_observations or [])[-6:],'chain_so_far':(state.chain or []),'coverage_gaps':gaps,
      'allowed_tools':_tools_block(tools),'mcp_tools':_mcp_block(tools),
      'previous_attempts':(state.completed_tool_fingerprints or [])[-20:],'remaining_budget':(usage.__dict__ if usage else {})}

def _upsert_hypothesis(aid,target,d,target_evidence,closed=False,default_hid=None):
    args=d.typed_arguments or {}
    hid=args.get('hypothesis_id') or default_hid or uid('HYP')
    facts=args.get('facts') if isinstance(args.get('facts'),dict) else {}
    with conn() as c:
        ex=c.execute('SELECT class,claim,title,severity,facts,evidence_ids,target_id FROM hypotheses WHERE id=?',(hid,)).fetchone()
        klass=args.get('class') or (ex['class'] if ex else None) or 'OBSERVATION'   # keep the candidate's class on update
        claim=args.get('claim') or (ex['claim'] if ex else None) or d.objective or klass.replace('_',' ').title()
        prev_facts=json.loads(ex['facts']) if ex and ex['facts'] else {}
        prev_ev=json.loads(ex['evidence_ids']) if ex and ex['evidence_ids'] else []
        merged_facts={**prev_facts,**facts}
        merged_ev=sorted(set(prev_ev)|set(target_evidence))
        impact=merged_facts.get('impact') if isinstance(merged_facts.get('impact'),dict) else {}
        sev,_=severity_for(klass,impact)
        if ex and ex['severity'] and not impact:sev=ex['severity']               # keep provisional severity until impact is shown
        status='rejected' if closed else (args.get('status') or 'needs_work')
        title=args.get('title') or (ex['title'] if ex else None) or claim
        tid=(target['id'] if target and target.get('id') else (ex['target_id'] if ex else None))
        if ex:
            c.execute('UPDATE hypotheses SET class=?,claim=?,status=?,reason=?,facts=?,evidence_ids=?,target_id=?,severity=?,title=?,updated_at=? WHERE id=?',(klass,claim,status,d.evidence_interpretation or '',json.dumps(merged_facts),json.dumps(merged_ev),tid,sev,title,now(),hid))
        else:
            c.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(hid,aid,klass,claim,status,d.evidence_interpretation or '',now(),now(),json.dumps(merged_facts),json.dumps(merged_ev),tid,sev,title))
    return hid

def _validate_open(aid):
    with conn() as c:
        rows=c.execute("SELECT * FROM hypotheses WHERE assessment_id=? AND status!='rejected'",(aid,)).fetchall()
        # in-scope is satisfied by a confirmed active URL target OR by an authorized artifact (scope confirmed, scope_version>=1)
        sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        scope=bool(c.execute("SELECT 1 FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchone()) or bool(sv and sv['scope_version']>=1)
        allev={x['id']:dict(x) for x in c.execute('SELECT * FROM evidence WHERE assessment_id=?',(aid,))}
        for r in rows:
            h=dict(r);h['facts']=json.loads(h['facts']) if h.get('facts') else {}
            evids=json.loads(h['evidence_ids']) if h.get('evidence_ids') else []
            ev=[allev[i] for i in evids if i in allev]
            status,gates=evaluate_hypothesis(h,ev,scope)
            c.execute('UPDATE hypotheses SET status=?,reason=?,updated_at=? WHERE id=?',(status,'; '.join(f'{g.gate}:{g.reason}' for g in gates),now(),h['id']))

def _resolve_satisfied_checkpoints(aid):
    """Mark any 'waiting' checkpoint satisfied once the agent has itself validated (or rejected) the
    hypothesis it was raised for — e.g. a device tool produced the evidence the checkpoint asked a human
    to capture. Returns the number resolved."""
    with conn() as c:
        done=[r['id'] for r in c.execute("SELECT id FROM hypotheses WHERE assessment_id=? AND status IN ('validated','rejected')",(aid,))]
        if not done:return 0
        q=','.join('?'*len(done))
        cur=c.execute(f"UPDATE checkpoints SET status='satisfied',updated_at=? WHERE assessment_id=? AND status='waiting' AND hypothesis_id IN ({q})",(now(),aid,*done))
        return cur.rowcount or 0

def finalize(aid,rid,state):
    n=_resolve_satisfied_checkpoints(aid)                            # genuine pauses the agent itself satisfied close here
    if n:emit(aid,'checkpoint.satisfied',f'{n} checkpoint(s) auto-resolved by on-device evidence',{'count':n})
    # Evidence-upload backlog removed: a lead the agent could not prove is NOT turned into a "capture this"
    # checkpoint for a human to fill. It stays an unconfirmed candidate (needs investigation); auto-resolution
    # (web search in Static, auto-capture in On-Device/Full Live) is the loop's job, not a human upload queue.
    # The run pauses ONLY if a GENUINE human pause is still waiting (device authorization / login / install).
    with conn() as c:
        seed_coverage(c,aid)                                         # COVERAGE_REVIEW
        rows=c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,)).fetchall()
        findings=correlate_hypotheses(_hyp_dicts(rows))              # CORRELATE (validated only) — always runs
        for f in findings:
            c.execute('INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)',(f['id'],aid,f['title'],f['severity'],'validated',f['description'],json.dumps(f['evidence_ids']),now()))
        paused=bool(c.execute("SELECT 1 FROM checkpoints WHERE assessment_id=? AND status='waiting'",(aid,)).fetchone())
        unconfirmed=c.execute("SELECT COUNT(*) n FROM hypotheses WHERE assessment_id=? AND status IN ('discovered','needs_work','unvalidated')",(aid,)).fetchone()['n']
        if paused:                                                   # a real human action is outstanding
            c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('paused','WAIT_CHECKPOINT',now(),rid))
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('awaiting_action',now(),aid))
            state.phase='WAIT_CHECKPOINT';state.status='paused'
        else:
            c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('complete','COMPLETE',now(),rid))
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('complete',now(),aid))
            state.phase='COMPLETE';state.status='complete'
        c.execute('INSERT OR REPLACE INTO graph_states VALUES(?,?,?,?)',(rid,aid,state.to_json(),now()))
    msg=('Assessment loop paused for a human action (device authorization / login / install)' if paused
         else f'Assessment loop complete — {len(findings)} finding(s), {unconfirmed} unconfirmed lead(s) needing investigation')
    emit(aid,'run.state',msg,{'run_id':rid,'findings':len(findings),'unconfirmed':unconfirmed,'awaiting_action':bool(paused)})

def _run_status(rid):
    with conn() as c:r=c.execute('SELECT status FROM runs WHERE id=?',(rid,)).fetchone()
    return r['status'] if r else None

async def agent_loop_core(aid,rid,runtime):
    """Budgeted, hypothesis-driven loop. First works each confirmed URL target, then works the open
    static candidate hypotheses (trying to produce the required_evidence their 6 gates still need),
    until the model finishes, budget/no-progress trips, or a human checkpoint is requested."""
    with conn() as c:
        arow=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
        if not arow:return
        a=dict(arow)
        targets=[dict(x) for x in c.execute("SELECT * FROM targets WHERE assessment_id=? AND decision='active'",(aid,))]
        srow=c.execute('SELECT state_json FROM graph_states WHERE run_id=?',(rid,)).fetchone()
    profile=a.get('capability_profile') or 'internal_disposable_uat'
    transport=json.loads(a.get('transport') or '{}')
    state=GraphState.from_json(srow['state_json']) if srow else GraphState(assessment_id=aid,run_id=rid,phase='PLAN')
    state.completed_tool_fingerprints=state.completed_tool_fingerprints or []
    cap=getattr(getattr(runtime,'budget',None),'max_attempts_per_hypothesis',25)
    state.status='running'
    _ru=getattr(runtime,'usage',None)
    if _ru is not None and state.usage:                              # resume with the budget already spent this assessment
        for k,v in state.usage.items():
            if hasattr(_ru,k):setattr(_ru,k,v)
    def _persist():
        u=getattr(runtime,'usage',None)
        if u is not None:state.usage={k:getattr(u,k) for k in vars(u)} # persist budget usage with the graph state
        with conn() as c:c.execute('INSERT OR REPLACE INTO graph_states VALUES(?,?,?,?)',(rid,aid,state.to_json(),now()))
    def _checkpoint(reason,work=None,extra=None):
        cpid=uid('CHK');hid=(work or {}).get('default_hid');req=None
        if hid:
            with conn() as c:hr=c.execute('SELECT facts FROM hypotheses WHERE id=?',(hid,)).fetchone()
            req=(json.loads(hr['facts']).get('required_evidence') if hr and hr['facts'] else None)
        instr=json.dumps({'reason':reason,'required_evidence':req,'work':(work or {}).get('label'),**(extra or {})})
        with conn() as c:c.execute('INSERT INTO checkpoints(id,assessment_id,run_id,hypothesis_id,kind,title,instructions,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(cpid,aid,rid,hid,'agent',reason,instr,'waiting',now(),now()))
        state.status='paused';state.human_checkpoint_id=cpid;state.phase='WAIT_SCOPE';_persist()
        with conn() as c:c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('paused',now(),rid))
        emit(aid,'checkpoint.required',reason,{'checkpoint_id':cpid,'hypothesis_id':hid,'required_evidence':req,'run_id':rid})
    async def _apply(d,work,evidence_list):
        """Execute one decision. Returns 'return' (stop the whole run), 'finish' (next work item), or 'continue'."""
        if d.action=='human_checkpoint':
            _checkpoint(d.objective or 'Human checkpoint requested',work);return 'return'
        if d.action=='run_tool':
            if d.side_effect_class not in capabilities.allowed_side_effects(profile):
                _checkpoint(f'{d.side_effect_class} action requires confirmation',work,{'tool':d.tool_name});return 'return'
            if not capabilities.tool_permitted(d.tool_name or '',work['target']['kind'],profile):
                emit(aid,'error',f'Tool not permitted by profile: {d.tool_name}',{'profile':profile})
            elif not _tool_allowed_in_mode(aid,d.tool_name or ''):
                _pv,_nw=_tool_meta(d.tool_name or '');_stg=_pipeline.stage_of_tool(d.tool_name or '',_pv,_nw)
                emit(aid,'pipeline.skip',f'{d.tool_name} skipped — {_stg} stage is not in the {_effective_mode(aid) or "current"} mode',{'tool':d.tool_name,'stage':_stg})
            else:
                try:
                    args=resolve_args(d,work['target'],transport,aid);res=await invoke_registered_tool(d.tool_name,args,allowed_scope=True)
                    path=ASSESS/aid/'evidence'/'raw'/f'{uid("TOOL")}.json';path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(res,indent=2,default=str));eid=uid('EV')
                    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'tool-{d.tool_name}',redact_text(f"{d.tool_name} on {work['target']['host']}"),str(path),sha256(path),now()))
                    emit(aid,'evidence.created',f'{d.tool_name} completed',{'evidence_id':eid,'fingerprint':res['fingerprint']})
                    evidence_list.append(eid);state.completed_tool_fingerprints.append(res['fingerprint'])
                    _record_observation(state,d.tool_name,d,res.get('result'))   # feed the tool's actual output back to the next turn
                    try:_maybe_bypass_fallthrough(aid,d.tool_name,args,res.get('result'))   # working defense -> finding + fall to mode below
                    except Exception:pass
                    u=getattr(runtime,'usage',None)
                    if u:
                        u.tool_attempts=getattr(u,'tool_attempts',0)+1
                        if tool_schemas.is_network_tool(d.tool_name):u.network_requests=getattr(u,'network_requests',0)+1
                except (ExecutionError,TypeError,KeyError,Exception) as e:
                    emit(aid,'error',f'Tool {d.tool_name} failed',{'error':str(e)})
            state.phase='OBSERVE';_persist();return 'continue'
        if d.action in ('update_hypothesis','close_hypothesis'):
            res=_research.resolution_from_chain(state.chain)   # web-search resolution -> stamp citations so it leaves the "needs investigation" pile
            if res:
                d.typed_arguments=dict(d.typed_arguments or {})
                f=dict(d.typed_arguments.get('facts') or {});f.setdefault('resolution',res);d.typed_arguments['facts']=f
            _upsert_hypothesis(aid,work['target'],d,evidence_list,closed=(d.action=='close_hypothesis'),default_hid=work.get('default_hid'));_record_reason(state,d.action,d);state.phase='REASON';_persist();return 'continue'
        if d.action=='finish_phase':return 'finish'
        return 'continue'
    async def _work(ctx_builder,work):
        """Run decision cycles for one work item (a target or a candidate). Returns 'return'/'halt'/'done'."""
        evidence_list=[];state.phase='HYPOTHESIZE';state.current_objective=work['label'];state.loop_iteration+=1;state.chain=[];_persist()
        attempts=0
        while attempts<cap:
            attempts+=1
            if _run_status(rid) in ('paused','cancelled'):_persist();return 'return'
            _u=getattr(runtime,'usage',None)
            if _u is not None and check(getattr(runtime,'budget',None) or Budget(),_u):   # per-assessment budget stops the run
                emit(aid,'run.state','Budget exhausted',{'usage':{k:getattr(_u,k) for k in vars(_u)}});_persist();return 'halt'
            with conn() as c:ctx=ctx_builder(c)
            step=await runtime.next(ctx)
            if step.get('status')!='decision':
                emit(aid,'run.state',f"Loop halted: {step.get('status')}",step);return 'halt'
            d=PentesterDecision(**step['decision']);emit(aid,'qwen.decision',d.concise_reason,step['decision'])
            sig=await _apply(d,work,evidence_list)
            if sig=='return':return 'return'
            _validate_open(aid)                                      # VALIDATE each open hypothesis against its evidence
            state.phase='ORIENT';_persist()
            if sig=='finish':return 'done'
            if work.get('default_hid'):                              # candidate resolved -> move on
                with conn() as c:row=c.execute('SELECT status FROM hypotheses WHERE id=?',(work['default_hid'],)).fetchone()
                if row and row['status'] in ('validated','rejected'):return 'done'
        return 'done'
    emit(aid,'qwen.decision','Autonomous assessment loop started',{'run_id':rid,'targets':len(targets),'profile':profile})
    for target in targets[:50]:
        work={'target':dict(target),'default_hid':None,'label':f"Assess {target['host']}{target['base_path']}"}
        r=await _work((lambda c,target=target:assemble_context(c,a,target,state,getattr(runtime,'usage',None),profile)),work)
        if r=='return':return
        if r=='halt':finalize(aid,rid,state);return
    with conn() as c:
        cands=[dict(x) for x in c.execute("SELECT * FROM hypotheses WHERE assessment_id=? AND target_id IS NULL AND status IN ('discovered','needs_work','unvalidated')",(aid,))]
    for cand in cands[:50]:
        work={'target':{'id':None,'url':cand.get('url'),'host':'artifact','kind':'artifact','base_path':''},'default_hid':cand['id'],'label':f"Validate candidate {cand['class']}"}
        r=await _work((lambda c,cand=cand:assemble_candidate_context(c,a,cand,state,getattr(runtime,'usage',None),profile)),work)
        if r=='return':return
        if r=='halt':finalize(aid,rid,state);return
    finalize(aid,rid,state)

async def agent_loop(aid,rid):
    with conn() as c:a=c.execute('SELECT model FROM assessments WHERE id=?',(aid,)).fetchone()
    runtime=AgentRuntime((a['model'] if a else 'qwen3-14b:40k'),os.getenv('OLLAMA_URL','http://127.0.0.1:11434'))
    await agent_loop_core(aid,rid,runtime)

# --- Route modules (included after every helper above is defined, so each module's
# `from backend.app.main import ...` resolves without a circular import). Register before the
# catch-all StaticFiles mount so API paths win over the frontend. ---
from backend.app.routes import (system as _r_system, device as _r_device, mcp as _r_mcp,   # noqa: E402
                                tools as _r_tools, checkpoints as _r_checkpoints,
                                assessments as _r_assessments, results as _r_results,
                                probes as _r_probes, runs as _r_runs)
for _rm in (_r_system, _r_device, _r_mcp, _r_tools, _r_checkpoints, _r_assessments, _r_results,
            _r_probes, _r_runs):
    app.include_router(_rm.router)

app.mount('/',StaticFiles(directory=str(ROOT/'frontend'),html=True),name='frontend')
