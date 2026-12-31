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


















from backend.app.engine import analyze_artifact, OllamaPentester, PentesterDecision, graphql_introspection
from backend.app.reporting import build_pdf

with conn() as c:
    for sql in [
      "CREATE TABLE IF NOT EXISTS coverage(id TEXT PRIMARY KEY,assessment_id TEXT,control TEXT,status TEXT,evidence_ids TEXT,limitations TEXT)",
      "CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,assessment_id TEXT,format TEXT,path TEXT,sha256 TEXT,created_at TEXT)"]:
        c.execute(sql)







from backend.app import pipeline as _pipeline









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
















# --- Orchestration engine (stage workers + agent loop) now lives in orchestrator.py. Imported
# here, after every helper it depends on is defined, and re-exported so routes and tests keep doing
# `from backend.app.main import agent_loop, finalize, _effective_mode, ...`. ---
from backend.app.orchestrator import (   # noqa: E402,F401
    _discover_targets, passive_worker, static_pass_worker, _start_static_pass, _deep_static,
    _static_done, _run_gate, _auto_scope, _effective_mode, _tool_meta, _tool_allowed_in_mode,
    _emit_pipeline_plan, resolve_args, _MCP_CALL_ARGSPEC, _arg_spec, _tools_block, _mcp_block,
    _digest_result, _record_observation, _record_reason, assemble_context, _hyp_dicts,
    assemble_candidate_context, _upsert_hypothesis, _validate_open, _resolve_satisfied_checkpoints,
    finalize, _run_status, agent_loop_core, agent_loop)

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
