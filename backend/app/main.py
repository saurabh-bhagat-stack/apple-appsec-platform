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

ROOT=Path(__file__).resolve().parents[2]
DATA=Path(os.getenv('APPLE_APPSEC_DATA', ROOT/'data'))   # default: alongside the app, not in ~/Library
DB=DATA/'app.db'; ASSESS=DATA/'assessments'; EVENTS: dict[str, asyncio.Queue]={}
DATA.mkdir(parents=True, exist_ok=True); ASSESS.mkdir(parents=True, exist_ok=True)

class _Conn(sqlite3.Connection):
    # sqlite3's own context manager commits/rolls back but never closes; close on exit so long
    # agent runs (many short transactions) don't leak file descriptors.
    def __exit__(self,*a):
        try:return super().__exit__(*a)
        finally:self.close()
def conn():
    c=sqlite3.connect(DB,factory=_Conn); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def init_db():
    with conn() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY,name TEXT,environment TEXT,status TEXT,model TEXT,transport TEXT,created_at TEXT,updated_at TEXT,scope_version INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,assessment_id TEXT,type TEXT,path TEXT,sha256 TEXT,size INTEGER,platform TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY,assessment_id TEXT,url TEXT,host TEXT,base_path TEXT,kind TEXT,source TEXT,decision TEXT DEFAULT 'unconfirmed');
        CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,assessment_id TEXT,status TEXT,phase TEXT,current_objective TEXT,created_at TEXT,updated_at TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,assessment_id TEXT,kind TEXT,summary TEXT,path TEXT,sha256 TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS hypotheses(id TEXT PRIMARY KEY,assessment_id TEXT,class TEXT,claim TEXT,status TEXT,reason TEXT,created_at TEXT,updated_at TEXT);
        CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY,assessment_id TEXT,title TEXT,severity TEXT,status TEXT,description TEXT,evidence_ids TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,assessment_id TEXT,type TEXT,summary TEXT,payload TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS app_config(key TEXT PRIMARY KEY,value TEXT);
        ''')
init_db()

def _ensure_col(c,table,col,decl):
    if col not in [r[1] for r in c.execute(f'PRAGMA table_info({table})')]:
        c.execute(f'ALTER TABLE {table} ADD COLUMN {col} {decl}')
with conn() as c:
    _ensure_col(c,'assessments','capability_profile',"TEXT DEFAULT 'internal_disposable_uat'")
    _ensure_col(c,'assessments','provider',"TEXT DEFAULT 'ollama'")   # which model provider the run uses
    _ensure_col(c,'assessments','scope_hosts',"TEXT DEFAULT ''")      # pre-authorized in-scope host allowlist (JSON)
    _ensure_col(c,'assessments','platform',"TEXT DEFAULT 'ios'")       # ios | macos (macos track reserved)
    _ensure_col(c,'assessments','mode',"TEXT DEFAULT ''")             # static | on_device | full_live (assessment depth)
    _ensure_col(c,'assessments','effective_mode',"TEXT DEFAULT ''")   # current mode after any bypass fall-through (<= mode)
    for _col in ('facts','evidence_ids','target_id','severity','title'):
        _ensure_col(c,'hypotheses',_col,'TEXT')

def now(): return datetime.now(timezone.utc).isoformat()
def uid(prefix): return f"{prefix}-{uuid.uuid4()}"
def rowdict(r): return dict(r) if r else None
def emit(aid, typ, summary, payload=None):
    with conn() as c: c.execute('INSERT INTO events(assessment_id,type,summary,payload,created_at) VALUES(?,?,?,?,?)',(aid,typ,summary,json.dumps(payload or {}),now()))
    q=EVENTS.setdefault(aid,asyncio.Queue())
    try:q.put_nowait({'type':typ,'summary':summary,'payload':payload or {},'timestamp':now()})
    except:pass

def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def detect_type(name):
    n=name.lower()
    for ext,typ,plat in [('.ipa','ipa','ios'),('.pkg','pkg','macos'),('.dmg','dmg','macos'),('.xcarchive','xcarchive','unknown'),('.app','app','unknown'),('.har','har','api'),('.json','json','unknown'),('.zip','zip','unknown')]:
        if n.endswith(ext):return typ,plat
    return 'file','unknown'

class AssessmentCreate(BaseModel):
    name:str=Field(min_length=1,max_length=120); environment:Literal['production','uat','staging','integration','sandbox','unknown']='unknown'; model_name:str=''; provider:str=''; transport:dict[str,Any]={'mode':'direct'}; capability_profile:str='internal_disposable_uat'; scope_hosts:list[str]=[]; preauthorize:bool=False; platform:str='ios'; mode:str=''
class ScopeDecision(BaseModel): target_id:str; decision:Literal['active','passive_only','excluded']
class ScopeConfirm(BaseModel): targets:list[ScopeDecision]; capability_profile:str='internal_disposable_uat'
class HttpProbe(BaseModel): target_id:str; method:str='GET'; path:str=''; headers:dict[str,str]={}; body:Any=None

app=FastAPI(title='Apple AppSec Platform',version='0.1.0')

@app.get('/api/system/health')
def health():
    tools={x:shutil.which(x) for x in ['git','python3','node','npm','codesign','otool','security','xcrun','pkgutil','hdiutil','xar','sqlite3','ssh','scp']}
    ollama=False
    try:
        with urlopen(os.getenv('OLLAMA_URL','http://127.0.0.1:11434')+'/api/tags',timeout=2) as r: ollama=r.status==200
    except: pass
    return {'status':'ok','data_dir':str(DATA),'database':str(DB),'ollama':ollama,'tools':tools}

from backend.app import providers as _providers
DEFAULT_MODEL_FALLBACK='qwen3-14b:40k'
def cfg_get(key,default=None):
    with conn() as c:r=c.execute('SELECT value FROM app_config WHERE key=?',(key,)).fetchone()
    return r['value'] if r else default
def cfg_set(key,value):
    with conn() as c:c.execute('INSERT OR REPLACE INTO app_config(key,value) VALUES(?,?)',(key,value))
def default_model(): return cfg_get('default_model',DEFAULT_MODEL_FALLBACK)
def default_provider(): return cfg_get('default_provider','ollama')

@app.get('/api/providers')
def list_model_providers():
    return {'data':_providers.list_providers()}

@app.get('/api/models')
def models(provider:str=''):
    pname=provider or default_provider()
    p=_providers.get(pname)
    if not p:raise HTTPException(404,f'unknown provider {pname!r}')
    return {'data':{'provider':pname,'label':p.label,'runnable':p.runnable,'available':p.available(),'models':p.list_models()}}

@app.get('/api/config')
def get_config():
    return {'data':{'default_provider':default_provider(),'default_model':default_model()}}

class DefaultModel(BaseModel):
    provider:str; model:str
@app.put('/api/config/default-model')
def set_default_model(x:DefaultModel):
    p=_providers.get(x.provider)
    if not p:raise HTTPException(404,f'unknown provider {x.provider!r}')
    if not x.model.strip():raise HTTPException(400,'model is required')
    cfg_set('default_provider',x.provider); cfg_set('default_model',x.model.strip())
    return {'data':{'default_provider':x.provider,'default_model':x.model.strip()}}

@app.post('/api/assessments')
def create_assessment(x:AssessmentCreate):
    aid=uid('ASM'); t=now(); transport=json.dumps(x.transport)
    model=x.model_name.strip() or default_model(); prov=x.provider.strip() or default_provider()
    prof=(x.capability_profile or 'internal_disposable_uat').strip()
    hosts=[h.strip() for h in x.scope_hosts if h.strip()] if x.preauthorize else []
    status='ready' if x.preauthorize else 'draft'; sv=1 if x.preauthorize else 0   # pre-authorizing is the human scope decision, made up front
    plat=(x.platform or 'ios').strip(); amode=(x.mode or '').strip()
    with conn() as c:c.execute('INSERT INTO assessments(id,name,environment,status,model,provider,transport,created_at,updated_at,scope_version,capability_profile,scope_hosts,platform,mode,effective_mode) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(aid,x.name,x.environment,status,model,prov,transport,t,t,sv,prof,json.dumps(hosts),plat,amode,amode))
    (ASSESS/aid/'inputs').mkdir(parents=True); (ASSESS/aid/'evidence'/'raw').mkdir(parents=True); (ASSESS/aid/'evidence'/'redacted').mkdir(parents=True); (ASSESS/aid/'workspace').mkdir(parents=True)
    emit(aid,'assessment.created',f'Assessment created ({plat}'+(f' · {amode}' if amode else '')+')',{'platform':plat,'mode':amode})
    if x.preauthorize:emit(aid,'scope.confirmed',f'Pre-authorized at creation (profile {prof}'+(f'; in-scope hosts: {", ".join(hosts)}' if hosts else '; static/artifact assessment only')+')',{'profile':prof,'hosts':hosts})
    with conn() as c:r=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
    return {'data':rowdict(r)}

@app.get('/api/assessments')
def list_assessments():
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM assessments ORDER BY created_at DESC')]}
@app.get('/api/assessments/{aid}')
def get_assessment(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
        if not a:raise HTTPException(404,'assessment not found')
        return {'data':dict(a)}

@app.post('/api/assessments/{aid}/artifacts')
async def upload_artifact(aid:str,file:UploadFile=File(...)):
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
    safe=Path(file.filename or 'artifact.bin').name; dst=ASSESS/aid/'inputs'/safe
    MAX_UPLOAD=int(os.environ.get('APPLE_APPSEC_MAX_UPLOAD',str(8*1024*1024*1024)));total=0
    with open(dst,'wb') as f:
        while b:=await file.read(1024*1024):
            total+=len(b)
            if total>MAX_UPLOAD:
                f.close();dst.unlink(missing_ok=True);raise HTTPException(413,f'artifact exceeds max upload size ({MAX_UPLOAD} bytes)')
            f.write(b)
    typ,platform=detect_type(safe); arid=uid('ART')
    with conn() as c:c.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)',(arid,aid,typ,str(dst),sha256(dst),dst.stat().st_size,platform,now()))
    emit(aid,'artifact.ingested',f'Artifact ingested: {safe}',{'artifact_id':arid,'type':typ,'platform':platform})
    run_id=_start_static_pass(aid)   # auto-kick background static analysis so scope populates on its own
    with conn() as c:r=c.execute('SELECT * FROM artifacts WHERE id=?',(arid,)).fetchone()
    d=rowdict(r); d['analysis_run_id']=run_id
    return {'data':d}

@app.get('/api/assessments/{aid}/artifacts')
def artifacts(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM artifacts WHERE assessment_id=?',(aid,))]}

@app.get('/api/assessments/{aid}/analysis')
def analysis_status(aid:str):
    """Background static-analysis status for the wizard/overview: running | done | failed | idle,
    plus discovered-target and candidate counts so the scope list can be shown as it fills in."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
        r=c.execute("SELECT status FROM runs WHERE assessment_id=? AND phase='STATIC_ANALYSIS' ORDER BY created_at DESC LIMIT 1",(aid,)).fetchone()
        tg=c.execute('SELECT COUNT(*) n FROM targets WHERE assessment_id=?',(aid,)).fetchone()['n']
        cand=c.execute('SELECT COUNT(*) n FROM hypotheses WHERE assessment_id=? AND target_id IS NULL',(aid,)).fetchone()['n']
        arts=c.execute('SELECT COUNT(*) n FROM artifacts WHERE assessment_id=?',(aid,)).fetchone()['n']
    return {'data':{'status':(r['status'] if r else 'idle'),'targets':tg,'candidates':cand,'artifacts':arts}}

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

@app.post('/api/assessments/{aid}/passive-analysis')
async def start_passive(aid:str):
    rid=uid('RUN');t=now()
    with conn() as c:c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PASSIVE_RECON','Profile application and discover targets',t,t))
    asyncio.create_task(asyncio.to_thread(passive_worker,aid,rid))
    with conn() as c:r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
    return {'data':rowdict(r)}

@app.get('/api/assessments/{aid}/targets')
def list_targets(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM targets WHERE assessment_id=? ORDER BY host,base_path',(aid,))]}
@app.put('/api/assessments/{aid}/scope')
def confirm_scope(aid:str,x:ScopeConfirm):
    with conn() as c:
        for d in x.targets:c.execute('UPDATE targets SET decision=? WHERE id=? AND assessment_id=?',(d.decision,d.target_id,aid))
        c.execute('UPDATE assessments SET scope_version=scope_version+1,status=?,capability_profile=?,updated_at=? WHERE id=?',('ready',x.capability_profile,now(),aid))
    emit(aid,'scope.confirmed','Assessment scope confirmed',{'profile':x.capability_profile})
    return {'data':{'confirmed':True}}

@app.post('/api/assessments/{aid}/runs')
def start_run(aid:str):
    rid=uid('RUN');t=now()
    with conn() as c:
        active=c.execute("SELECT id FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchall()
        if not active:raise HTTPException(400,'no active targets confirmed')
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PENTEST_LOOP','Build hypotheses and run evidence-driven tests',t,t))
    emit(aid,'qwen.decision','Assessment pentest loop started',{'run_id':rid})
    with conn() as c:r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
    return {'data':rowdict(r)}

@app.get('/api/assessments/{aid}/runs')
def runs(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM runs WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}
@app.get('/api/assessments/{aid}/evidence')
def evidence(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM evidence WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}
@app.get('/api/assessments/{aid}/hypotheses')
def hypotheses(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]}
@app.get('/api/assessments/{aid}/candidates')
def candidates(aid:str):
    """Candidate leads bucketed by how far auto-resolution got them, so the report is not a pile of
    'please investigate': validated (became findings), resolved (closed/benign — with the web-search
    citation when research closed it), and unconfirmed (still needs investigation). Open leads that
    carry a facts.resolution count as resolved even if still 'needs_work'."""
    buckets={'validated':[],'resolved':[],'unconfirmed':[]}
    with conn() as c:rows=[dict(r) for r in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]
    for r in rows:
        f=json.loads(r['facts']) if r.get('facts') else {}
        item={'id':r['id'],'class':r['class'],'claim':r['claim'],'status':r['status'],'severity':r['severity'],'reason':r['reason'],'resolution':f.get('resolution')}
        st=r['status']
        if st=='validated':buckets['validated'].append(item)
        elif st in ('rejected','expected_behavior','closed') or f.get('resolution'):buckets['resolved'].append(item)
        else:buckets['unconfirmed'].append(item)
    return {'data':{**buckets,'counts':{k:len(v) for k,v in buckets.items()}}}
@app.get('/api/assessments/{aid}/findings')
def findings(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM findings WHERE assessment_id=?',(aid,))]}
@app.get('/api/assessments/{aid}/events')
async def event_stream(aid:str):
    async def gen():
        with conn() as c: old=[dict(r) for r in c.execute('SELECT * FROM events WHERE assessment_id=? ORDER BY seq',(aid,))]
        for e in old: yield f"data: {json.dumps(e)}\n\n"
        q=EVENTS.setdefault(aid,asyncio.Queue())
        while True:
            try:e=await asyncio.wait_for(q.get(),15);yield f"data: {json.dumps(e)}\n\n"
            except asyncio.TimeoutError:yield ': keepalive\n\n'
    return StreamingResponse(gen(),media_type='text/event-stream')

@app.post('/api/assessments/{aid}/http-probe')
async def http_probe(aid:str,x:HttpProbe):
    import httpx
    with conn() as c:t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone();a=c.execute('SELECT transport FROM assessments WHERE id=?',(aid,)).fetchone()
    if not t:raise HTTPException(403,'target is not active in confirmed scope')
    base=t['url']; from urllib.parse import urljoin,urlparse
    url=urljoin(base,x.path); z=urlparse(url)
    if z.hostname!=t['host']:raise HTTPException(403,'destination leaves confirmed target')
    transport=json.loads(a['transport'] or '{}'); proxy=transport.get('proxy_url') if transport.get('mode')=='burp' else None
    started=time.perf_counter()
    async with httpx.AsyncClient(proxy=proxy,verify=transport.get('verify_tls',True),follow_redirects=False,timeout=30) as client:
        r=await client.request(x.method,url,headers=x.headers,json=x.body if isinstance(x.body,(dict,list)) else None,content=x.body if isinstance(x.body,str) else None)
    elapsed=time.perf_counter()-started; body=r.text[:100000]
    path=ASSESS/aid/'evidence'/'raw'/f"{uid('HTTP')}.json"; path.write_text(json.dumps({'request':{'method':x.method,'url':url,'headers':'[REDACTED]'},'response':{'status':r.status_code,'headers':dict(r.headers),'body':body},'elapsed':elapsed},indent=2))
    evid=uid('EV');
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(evid,aid,'http',f'{x.method} {url} -> {r.status_code}',str(path),sha256(path),now()))
    emit(aid,'evidence.created',f'HTTP evidence captured: {r.status_code}',{'evidence_id':evid,'elapsed':elapsed})
    return {'data':{'evidence_id':evid,'status_code':r.status_code,'headers':dict(r.headers),'body_preview':body[:4000],'elapsed':elapsed}}

@app.get('/api/evidence/{eid}/download')
def download_evidence(eid:str):
    with conn() as c:e=c.execute('SELECT path FROM evidence WHERE id=?',(eid,)).fetchone()
    if not e:raise HTTPException(404,'evidence not found')
    return FileResponse(e['path'])



from backend.app.engine import analyze_artifact, OllamaPentester, PentesterDecision, graphql_introspection
from backend.app.reporting import build_pdf

with conn() as c:
    for sql in [
      "CREATE TABLE IF NOT EXISTS coverage(id TEXT PRIMARY KEY,assessment_id TEXT,control TEXT,status TEXT,evidence_ids TEXT,limitations TEXT)",
      "CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,assessment_id TEXT,format TEXT,path TEXT,sha256 TEXT,created_at TEXT)"]:
        c.execute(sql)

@app.post('/api/assessments/{aid}/agent-run')
async def agent_run(aid:str):
    rid=uid('RUN');t=now()
    with conn() as c:
        active=c.execute("SELECT 1 FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchone()
        sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        cand=c.execute("SELECT 1 FROM hypotheses WHERE assessment_id=? AND target_id IS NULL AND status IN ('discovered','needs_work','unvalidated')",(aid,)).fetchone()
        # start if there are confirmed URL targets, or an authorized artifact (scope confirmed) with static candidates to work
        if not active and not (cand and sv and sv['scope_version']>=1):
            raise HTTPException(400,'nothing to assess: confirm scope and run Deep Static Analysis (or confirm at least one active target)')
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PENTEST_LOOP','Autonomous Qwen assessment',t,t))
        gs=GraphState(assessment_id=aid,run_id=rid,phase='PLAN');c.execute('INSERT OR REPLACE INTO graph_states VALUES(?,?,?,?)',(rid,aid,gs.to_json(),now()))
    asyncio.create_task(agent_loop(aid,rid));return {'data':{'run_id':rid,'status':'running'}}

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

@app.post('/api/assessments/{aid}/deep-passive-analysis')
async def deep_passive(aid:str):
    with conn() as c:has=bool(c.execute('SELECT 1 FROM artifacts WHERE assessment_id=?',(aid,)).fetchone())
    if not has:raise HTTPException(400,'no artifacts')
    total_candidates=await asyncio.to_thread(_deep_static,aid)
    with conn() as c:
        sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        if not (sv and (sv['scope_version'] or 0)>=1):   # never downgrade an already-authorized assessment back to scope_required
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('scope_required',now(),aid))
    return {'data':{'completed':True,'candidate_hypotheses':total_candidates}}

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

async def _orchestrate(aid):
    """One autonomous pass: static discovery + deep static, apply any pre-authorized scope, then the agent loop,
    SEQUENCED by the staged pipeline — the effective mode decides how far down we go (static → system →
    runtime → dynamic). Static mode stops after the static stage; the per-tool mode gate keeps the agent's
    device/traffic tools to the stages the mode allows. When NOT pre-authorized, it still stops at the scope
    gate — that decision stays with the human."""
    try:
        mode=_effective_mode(aid)   # chosen mode == effective at the start of a run (unless a prior run dropped it)
        if not _static_done(aid):
            rid=uid('RUN');t=now()
            with conn() as c:c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PASSIVE_RECON','Profile application and discover targets',t,t))
            await asyncio.to_thread(passive_worker,aid,rid)   # discover URL targets from the build (static stage)
            await deep_passive(aid)                           # deep static + candidate hypotheses (static stage)
        eff=_effective_mode(aid);_emit_pipeline_plan(aid,mode,eff)
        # static-only mode: the pipeline ends at the static stage — no device or traffic stages run
        if _pipeline.stages_for(eff)==['static']:
            emit(aid,'run.state','Static mode — pipeline complete at the static stage (build-only; no device or traffic). Review findings & candidates.',{});return
        # if pre-authorized up front, apply the declared host scope to the freshly discovered targets (no human stop)
        with conn() as c:sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        if sv and (sv['scope_version'] or 0)>=1:_auto_scope(aid)
        active,cand,scoped,tg=_run_gate(aid)
        if active or (cand and scoped):
            try:await agent_run(aid)                          # authorized -> run the autonomous loop
            except HTTPException as e:emit(aid,'error',str(e.detail),{})
        elif (not scoped) and (cand or tg):
            emit(aid,'checkpoint.required','Static analysis complete — confirm scope & capability profile in the Scope tab to authorize the agent, then Run full assessment again',{})
        else:
            emit(aid,'run.state','Static analysis complete — no testable leads were discovered from the build',{})
    except Exception as e:
        emit(aid,'error',f'orchestration failed: {e}',{})

@app.post('/api/assessments/{aid}/run-full')
async def run_full(aid:str):
    """Single orchestrated entry point: static analysis -> scope/authorization gate -> autonomous agent."""
    with conn() as c:
        a=c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone()
        if not a:raise HTTPException(404,'assessment not found')
        has_art=bool(c.execute('SELECT 1 FROM artifacts WHERE assessment_id=?',(aid,)).fetchone())
        running=bool(c.execute("SELECT 1 FROM runs WHERE assessment_id=? AND status='running'",(aid,)).fetchone())
    if not has_art:return {'data':{'status':'needs_artifact','message':'Upload a build first, then Run full assessment.'}}
    if running:return {'data':{'status':'running','message':'A run is already in progress — see Activity.'}}
    if _static_done(aid):   # static already ran: answer the gate synchronously so the user knows the next action
        if _pipeline.stages_for(_effective_mode(aid))==['static']:
            return {'data':{'status':'static_complete','message':'Static mode: static analysis is complete — review findings & candidates. No device or traffic stages run in this mode.'}}
        active,cand,scoped,tg=_run_gate(aid)
        if not (active or (cand and scoped)):
            if (not scoped) and (cand or tg):
                return {'data':{'status':'needs_scope','message':'Confirm scope & capability profile in the Scope tab to authorize the agent, then Run full assessment again.'}}
            return {'data':{'status':'no_leads','message':'Static analysis found no testable leads; nothing for the agent to run.'}}
    asyncio.create_task(_orchestrate(aid))
    return {'data':{'status':'started','message':'Running: static analysis → scope gate → autonomous agent. Watch Activity.'}}

@app.get('/api/assessments/{aid}/coverage')
def get_coverage(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))]}

@app.get('/api/assessments/{aid}/pipeline')
def pipeline_status(aid:str):
    """The staged pipeline for this assessment: the chosen + effective mode, and per-stage status
    (done | enabled | dropped | excluded). 'done' = that stage has produced evidence; static counts the
    url-scan evidence, the device/dynamic stages count tool evidence mapped to their stage."""
    with conn() as c:
        a=c.execute('SELECT mode,effective_mode FROM assessments WHERE id=?',(aid,)).fetchone()
        if not a:raise HTTPException(404,'assessment not found')
        mode=a['mode'] or '';eff=a['effective_mode'] or mode
        static_done=bool(c.execute("SELECT 1 FROM evidence WHERE assessment_id=? AND kind='artifact-url-scan'",(aid,)).fetchone())
        kinds=[r['kind'][5:] for r in c.execute("SELECT DISTINCT kind FROM evidence WHERE assessment_id=? AND kind LIKE 'tool-%'",(aid,)).fetchall()]
    done={'static'} if static_done else set()
    for name in kinds:
        pv,nw=_tool_meta(name);done.add(_pipeline.stage_of_tool(name,pv,nw))
    stages=[{'stage':s['stage'],'status':s['status'],'done':s['stage'] in done} for s in _pipeline.plan(mode,eff)]
    return {'data':{'mode':mode,'effective_mode':eff,'stages':stages}}

from backend.app import ledger as _ledger

@app.get('/api/assessments/{aid}/ledger')
def coverage_ledger(aid:str):
    """File-level coverage ledger: every file in the extracted build, classified by what it is and
    which static analyzers cover it, so the report can prove completeness (nothing silently ignored).
    Computed live from each artifact's extracted workspace, so it always reflects the current build."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
        arts=[dict(x) for x in c.execute('SELECT id,path FROM artifacts WHERE assessment_id=?',(aid,))]
    files=[];extracted=0
    for ar in arts:
        ws=ASSESS/aid/'workspace'/ar['id']
        if not ws.exists():continue
        extracted+=1
        for p in ws.rglob('*'):
            if p.is_symlink() or not p.is_file():continue
            try:size=p.stat().st_size
            except Exception:size=0
            files.append((str(p.relative_to(ws)),size))
    led=_ledger.build_ledger(files)
    led['artifacts']=len(arts);led['extracted']=extracted
    led['entries']=led['entries'][:3000]   # cap payload; summary counts are always over the full set
    return {'data':led}

@app.post('/api/assessments/{aid}/reports')
def create_report(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone();finds=[dict(x) for x in c.execute("SELECT * FROM findings WHERE assessment_id=? AND status='validated'",(aid,))];cov=[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))]
    if not a:raise HTTPException(404,'assessment not found')
    path=ASSESS/aid/'reports';path.mkdir(exist_ok=True);pdf=path/f"{a['name'].replace(' ','_')}_report.pdf";build_pdf(pdf,dict(a),finds,cov,['Report is limited to the tested artifacts, targets, roles and runtime states.'])
    rid=uid('RPT');
    with conn() as c:c.execute('INSERT INTO reports VALUES(?,?,?,?,?,?)',(rid,aid,'pdf',str(pdf),sha256(pdf),now()))
    return FileResponse(pdf,media_type='application/pdf',filename=pdf.name)

@app.get('/api/assessments/{aid}/reports')
def list_reports(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM reports WHERE assessment_id=?',(aid,))]}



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

@app.get('/api/tools')
def tool_catalog(): return {'data':catalog()}

@app.post('/api/runs/{rid}/pause')
def pause_run(rid:str):
    with conn() as c:
        r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
        if not r:raise HTTPException(404,'run not found')
        c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('paused',now(),rid))
    emit(r['assessment_id'],'run.state','Run paused',{'run_id':rid});return {'data':{'id':rid,'status':'paused'}}

@app.post('/api/runs/{rid}/resume')
async def resume_run(rid:str):
    with conn() as c:
        r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
        if not r:raise HTTPException(404,'run not found')
        c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('running',now(),rid))
        has_state=bool(c.execute('SELECT 1 FROM graph_states WHERE run_id=?',(rid,)).fetchone())
    emit(r['assessment_id'],'run.state','Run resumed',{'run_id':rid})
    if has_state and r['phase']=='PENTEST_LOOP':  # re-enter the autonomous loop from persisted graph state
        asyncio.create_task(agent_loop(r['assessment_id'],rid))
    return {'data':{'id':rid,'status':'running'}}

@app.post('/api/runs/{rid}/cancel')
def cancel_run(rid:str):
    with conn() as c:
        r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
        if not r:raise HTTPException(404,'run not found')
        c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('cancelled',now(),rid))
    emit(r['assessment_id'],'run.state','Run cancelled',{'run_id':rid});return {'data':{'id':rid,'status':'cancelled'}}

@app.post('/api/assessments/{aid}/validate-hypotheses')
def validate_all(aid:str):
    with conn() as c:
        hs=[dict(x) for x in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]
        scoped=bool(c.execute("SELECT 1 FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchone())
        ev=[dict(x) for x in c.execute('SELECT * FROM evidence WHERE assessment_id=?',(aid,))]
        result=[]
        for h in hs:
            status,gates=evaluate_hypothesis({'facts':{}},ev,scoped)
            c.execute('UPDATE hypotheses SET status=?,reason=?,updated_at=? WHERE id=?',(status,'; '.join(f'{g.gate}:{g.reason}' for g in gates),now(),h['id']))
            result.append({'id':h['id'],'status':status,'gates':[g.__dict__ for g in gates]})
    return {'data':result}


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

@app.post('/api/assessments/{aid}/coverage/seed')
def coverage_seed(aid:str):
    with conn() as c: seed_coverage(c,aid)
    return get_coverage(aid)

@app.get('/api/assessments/{aid}/audit')
def audit(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM events WHERE assessment_id=? ORDER BY seq DESC LIMIT 2000',(aid,))]}

@app.delete('/api/assessments/{aid}')
def delete_assessment(aid:str):
    with conn() as c:
        if c.execute("SELECT 1 FROM runs WHERE assessment_id=? AND status='running'",(aid,)).fetchone():raise HTTPException(409,'cannot delete an active assessment')
        for t in ['reports','coverage','findings','hypotheses','evidence','runs','targets','artifacts','events']:
            try:c.execute(f'DELETE FROM {t} WHERE assessment_id=?',(aid,))
            except sqlite3.OperationalError:pass
        c.execute('DELETE FROM assessments WHERE id=?',(aid,))
    shutil.rmtree(ASSESS/aid,ignore_errors=True);return {'data':{'deleted':True}}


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

class DeviceReg(BaseModel):
    host:str; ssh_user:str; password:str; bundle_id:str|None=None; port:int=22

@app.post('/api/assessments/{aid}/device')
def register_device(aid:str,x:DeviceReg):
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
    h=VAULT.put(x.password,'device-ssh')          # password kept ONLY as a vault handle; never persisted or echoed
    with conn() as c:c.execute('INSERT OR REPLACE INTO devices VALUES(?,?,?,?,?,?)',(aid,x.host,x.ssh_user,h,x.bundle_id,now()))
    return {'data':{'host':x.host,'ssh_user':x.ssh_user,'bundle_id':x.bundle_id,'registered':True}}

@app.get('/api/assessments/{aid}/device')
def get_device(aid:str):
    """Registered-device metadata for the UI (never the password — that lives only in the vault)."""
    with conn() as c:d=c.execute('SELECT host,ssh_user,bundle_id,created_at FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    if not d:return {'data':{'registered':False}}
    return {'data':{'registered':True,'host':d['host'],'ssh_user':d['ssh_user'],'bundle_id':d['bundle_id'],'created_at':d['created_at']}}

@app.get('/api/assessments/{aid}/device/apps')
def device_apps(aid:str):
    """Installed apps on the connected device (frida-ps -Uia equivalent, via the Frida bindings) for the
    target picker. Uses the registered device session when present, else a plain USB device. Returns a
    friendly empty list + error (never a 500) when the device/frida is not reachable, so the UI can guide."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
    sess=_device_session(aid) or DeviceSession(transport='usb')
    res=frida_enumerate_apps(RealFridaEngine(sess))
    if res.status!='ok':
        return {'data':{'apps':[],'count':0,'error':'; '.join(res.limitations) or 'could not list installed apps'}}
    apps=sorted(res.facts.get('apps',[]),key=lambda a:(a.get('name') or a.get('identifier') or '').lower())
    return {'data':{'apps':apps,'count':len(apps),'error':''}}

class BundlePick(BaseModel): bundle_id:str
@app.put('/api/assessments/{aid}/device/bundle')
def set_device_bundle(aid:str,x:BundlePick):
    """Set just the target bundle id on the already-registered device (used by the app picker) without
    re-sending SSH creds. 404 when no device is registered yet — the picker then only fills the field."""
    b=(x.bundle_id or '').strip() or None
    with conn() as c:
        if not c.execute('SELECT 1 FROM devices WHERE assessment_id=?',(aid,)).fetchone():raise HTTPException(404,'no device registered')
        c.execute('UPDATE devices SET bundle_id=? WHERE assessment_id=?',(b,aid))
    emit(aid,'device.target',f'Target app set to {b}' if b else 'Target app cleared',{'bundle_id':b})
    return {'data':{'bundle_id':b}}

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

class BypassReport(BaseModel): bypass:Literal['ssl_pinning','jailbreak_detection','frida_attach']
@app.post('/api/assessments/{aid}/bypass-failure')
def report_bypass_failure(aid:str,x:BypassReport):
    """Manually record a bypass failure (defense present) and fall to the mode below. The run loop does
    this automatically for the ssl_unpin/jb_bypass recipes; this endpoint also covers frida_attach."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
        summ=apply_bypass_failure(aid,x.bypass,c)
    if summ:emit(aid,'bypass.fallthrough',f"{x.bypass}: "+(f"dropped to {summ['effective_mode']}" if summ['dropped'] else 'recorded'),summ)
    return {'data':summ}

# ---------- Stage 1: MCP server registry (configure external MCP connectors from the UI) ----------
class McpServerReg(BaseModel):
    name:str; url:str; transport:str='http'; token:str|None=None; enabled:bool=True; token_env:str=''
class McpTokenUpdate(BaseModel):
    token:str
class McpTokenEnv(BaseModel):
    token_env:str

def _mcp_public(r):
    env=(r['token_env'] or '') if 'token_env' in r.keys() else ''
    return {'id':r['id'],'name':r['name'],'transport':r['transport'],'url':r['url'],
            'enabled':bool(r['enabled']),'has_token':bool(r['secret_handle']),'token_env':env,
            'last_status':r['last_status'],'tool_count':r['tool_count']}

@app.get('/api/mcp-servers')
def list_mcp_servers():
    with conn() as c:
        rows=c.execute('SELECT * FROM mcp_servers ORDER BY created_at').fetchall()
    return {'data':[_mcp_public(r) for r in rows]}   # never returns the token

@app.post('/api/mcp-servers')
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

@app.delete('/api/mcp-servers/{sid}')
def delete_mcp_server(sid:str):
    with conn() as c:
        row=c.execute('SELECT secret_handle FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        if row['secret_handle']:VAULT.delete(row['secret_handle'])
        c.execute('DELETE FROM mcp_servers WHERE id=?',(sid,))
    return {'data':{'deleted':True}}

@app.post('/api/mcp-servers/{sid}/toggle')
def toggle_mcp_server(sid:str):
    with conn() as c:
        row=c.execute('SELECT enabled FROM mcp_servers WHERE id=?',(sid,)).fetchone()
        if not row:raise HTTPException(404,'mcp server not found')
        newv=0 if row['enabled'] else 1
        c.execute('UPDATE mcp_servers SET enabled=? WHERE id=?',(newv,sid))
    return {'data':{'enabled':bool(newv)}}

@app.post('/api/mcp-servers/{sid}/token')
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

@app.post('/api/mcp-servers/{sid}/token-env')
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

@app.post('/api/mcp-servers/{sid}/test')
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

@app.get('/api/mcp-tools')
def list_mcp_tools():
    return {'data':mcp_tool_catalog()}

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

@app.get('/api/assessments/{aid}/preflight')
def preflight_endpoint(aid:str):
    with conn() as c:
        row=c.execute('SELECT mode FROM assessments WHERE id=?',(aid,)).fetchone()
        if not row:raise HTTPException(404,'assessment not found')
    p=gather_preflight(aid);out=_pf.build_checks(p,(row['mode'] or ''));out['identity']=_pf_identity(p)
    return {'data':out}

@app.post('/api/assessments/{aid}/preflight/heal')
def preflight_heal(aid:str):
    """Attempt the SAFE auto-heal actions plan_heal() selects for the current device state (start
    frida-server, …), over SSH, then re-gather and return the fresh checklist. User-initiated only."""
    with conn() as c:
        row=c.execute('SELECT mode FROM assessments WHERE id=?',(aid,)).fetchone()
        if not row:raise HTTPException(404,'assessment not found')
        dev=c.execute('SELECT * FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    mode=(row['mode'] or '');p=gather_preflight(aid);before=_pf.build_checks(p,mode)['level'];plan=_pf.plan_heal(p,mode);results=[]
    if plan:
        pw=None
        if dev:
            try:pw=VAULT.get(dev['secret_handle'])
            except Exception:pw=None
        prefix=p.get('jb_prefix') or ''
        for act in plan:
            fn=_HEAL_EXEC.get(act.key)
            if pw is None or not dev or not fn:
                results.append({**act.to_dict(),'ok':False,'detail':'device credential unavailable — re-register the device' if (pw is None or not dev) else 'no executor for this action'})
            else:
                ok,detail=fn(dev['host'],dev['ssh_user'],pw,prefix);results.append({**act.to_dict(),'ok':ok,'detail':detail})
            emit(aid,'preflight.heal',f"{act.label}: {('ok' if results[-1]['ok'] else 'failed')}",{'action':act.key,'ok':results[-1]['ok']})
    p2=gather_preflight(aid);after=_pf.build_checks(p2,mode);after['identity']=_pf_identity(p2)
    return {'data':{'before_level':before,'after_level':after['level'],'actions':results,'checks':after}}

class RawRequestImport(BaseModel):
    raw_request:str
    scheme:Literal['http','https']='https'

@app.post('/api/assessments/{aid}/request-templates/import')
def import_request(aid:str,x:RawRequestImport):
    t=parse_raw_http(x.raw_request,x.scheme);tid=uid('REQ')
    with conn() as c:c.execute('INSERT INTO request_templates VALUES(?,?,?,?,?,?,?,?)',(tid,aid,t.method,t.url,json.dumps(t.headers),t.body,json.dumps(t.secret_handles),now()))
    emit(aid,'request.imported','HTTP request template imported',{'request_template_id':tid,'url':t.url,'secret_handle_count':len(t.secret_handles)})
    return {'data':{'id':tid,**t.model_dump()}}

@app.get('/api/assessments/{aid}/request-templates')
def request_templates(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM request_templates WHERE assessment_id=?',(aid,))]}

@app.get('/api/runs/{rid}/graph-state')
def graph_state(rid:str):
    with conn() as c:r=c.execute('SELECT * FROM graph_states WHERE run_id=?',(rid,)).fetchone()
    if not r:raise HTTPException(404,'graph state not found')
    return {'data':json.loads(r['state_json'])}

@app.post('/api/runs/{rid}/graph-transition/{event}')
def graph_transition(rid:str,event:str):
    with conn() as c:r=c.execute('SELECT * FROM graph_states WHERE run_id=?',(rid,)).fetchone()
    if not r:raise HTTPException(404,'graph state not found')
    try:s=next_phase(GraphState.from_json(r['state_json']),event)
    except ValueError as e:raise HTTPException(409,str(e))
    with conn() as c:c.execute('UPDATE graph_states SET state_json=?,updated_at=? WHERE run_id=?',(s.to_json(),now(),rid))
    emit(s.assessment_id,'run.state',f'Graph transitioned to {s.phase}',{'run_id':rid,'phase':s.phase,'event':event})
    return {'data':json.loads(s.to_json())}

@app.get('/api/assessments/{aid}/budgets')
def assessment_budgets(aid:str):
    with conn() as c:row=c.execute('SELECT state_json FROM graph_states WHERE assessment_id=? ORDER BY updated_at DESC LIMIT 1',(aid,)).fetchone()
    u=(json.loads(row['state_json']).get('usage') if row else None) or {}
    usage=Usage(**{k:u.get(k,0) for k in Usage().__dict__})
    b=Budget()
    return {'data':{'limits':b.__dict__,'usage':usage.__dict__,'exhausted':check(b,usage)}}


from backend.app.api_testing import parameter_probe,graphql_operations,PAYLOADS
register(ToolDefinition('http_parameter_probe','1.0','Run bounded parameter payload probes',True,True,side_effect_class='read_only'),parameter_probe)
register(ToolDefinition('graphql_operation_catalog','1.0','Catalog GraphQL operations from schema'),graphql_operations)

class ParameterProbeRequest(BaseModel):
    target_id:str
    method:str='POST'
    headers:dict[str,str]={}
    body:dict[str,Any]
    parameter:str
    payload_class:Literal['sqli','nosqli','ssti','traversal','ssrf','cmdi']

@app.post('/api/assessments/{aid}/parameter-probe')
async def run_parameter_probe(aid:str,x:ParameterProbeRequest):
    with conn() as c:
        t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone();a=c.execute('SELECT transport FROM assessments WHERE id=?',(aid,)).fetchone()
    if not t:raise HTTPException(403,'target not confirmed active')
    tr=json.loads(a['transport'] or '{}');proxy=tr.get('proxy_url') if tr.get('mode')=='burp' else None
    result=await parameter_probe(x.method,t['url'],x.headers,x.body,x.parameter,PAYLOADS[x.payload_class],proxy,tr.get('verify_tls',True))
    path=ASSESS/aid/'evidence'/'raw'/f'{uid("PROBE")}.json';path.write_text(json.dumps(result.model_dump(),indent=2,default=str));eid=uid('EV')
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'probe-{x.payload_class}',f'{x.payload_class} probe on {x.parameter}: {len(result.facts.get("interesting",[]))} interesting',str(path),sha256(path),now()))
    emit(aid,'evidence.created',f'{x.payload_class} probe complete',{'evidence_id':eid,'interesting':len(result.facts.get('interesting',[]))})
    return {'data':{'evidence_id':eid,**result.model_dump()}}


from backend.app.findings import correlate_hypotheses,severity_for
from backend.app.curl_export import to_curl
from backend.app.hypothesis_rules import classify_observation
from backend.app.snapshots import snapshot_tree,diff_snapshots
register(ToolDefinition('snapshot_tree','1.0','Capture local filesystem snapshot'),snapshot_tree)
register(ToolDefinition('snapshot_diff','1.0','Compare local filesystem snapshots'),diff_snapshots)

class CurlExportRequest(BaseModel):
    method:str
    url:str
    headers:dict[str,str]={}
    body:str|None=None

@app.post('/api/assessments/{aid}/curl-export')
def curl_export(aid:str,x:CurlExportRequest):
    return {'data':{'curl':to_curl(x.method,x.url,x.headers,x.body,True)}}

@app.post('/api/assessments/{aid}/correlate-findings')
def correlate_findings_endpoint(aid:str):
    with conn() as c:
        rows=c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,)).fetchall()
        findings=correlate_hypotheses(_hyp_dicts(rows))  # correlate_hypotheses only emits validated ones
        for f in findings:
            c.execute('INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)',(f['id'],aid,f['title'],f['severity'],'validated',f['description'],json.dumps(f['evidence_ids']),now()))
    return {'data':findings}

class ObservationClassifyRequest(BaseModel):
    type:str
    value:Any
    source:str|None=None
    claim:str|None=None

@app.post('/api/observations/classify')
def observation_classify(x:ObservationClassifyRequest):return {'data':classify_observation(x.model_dump())}


from backend.app.importers import import_har,import_postman,import_openapi
from backend.app.archive import export_assessment
from backend.app.tls_cors import cors_check,tls_certificate
from backend.app.reporting_v2 import build_full_report
register(ToolDefinition('import_har','1.0','Import HAR request inventory'),import_har)
register(ToolDefinition('import_postman','1.0','Import Postman collection'),import_postman)
register(ToolDefinition('import_openapi','1.0','Import OpenAPI schema'),import_openapi)
register(ToolDefinition('cors_check','1.0','Run CORS preflight check',True,True),cors_check)
register(ToolDefinition('tls_certificate','1.0','Inspect TLS certificate',True,True),tls_certificate)

@app.post('/api/assessments/{aid}/imports/{kind}')
def structured_import(aid:str,kind:str,artifact_id:str):
    with conn() as c:a=c.execute('SELECT * FROM artifacts WHERE id=? AND assessment_id=?',(artifact_id,aid)).fetchone()
    if not a:raise HTTPException(404,'artifact not found')
    fn={'har':import_har,'postman':import_postman,'openapi':import_openapi}.get(kind)
    if not fn:raise HTTPException(400,'unknown import kind')
    r=fn(Path(a['path']));path=ASSESS/aid/'evidence'/'raw'/f'import_{kind}_{artifact_id}.json';path.write_text(json.dumps(r.model_dump(),indent=2,default=str));eid=uid('EV')
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'import-{kind}',f'{kind} import: {r.status}',str(path),sha256(path),now()))
    return {'data':{'evidence_id':eid,**r.model_dump()}}

@app.post('/api/assessments/{aid}/export')
def archive_export(aid:str,include_raw:bool=False):
    path=ASSESS/aid/'reports';path.mkdir(exist_ok=True);out=path/f'{aid}_assessment.zip';r=export_assessment(DATA,aid,out,include_raw)
    if r.status!='ok':raise HTTPException(400,r.limitations)
    return FileResponse(out,media_type='application/zip',filename=out.name)

@app.get('/api/assessments/{aid}/full-report')
@app.post('/api/assessments/{aid}/full-report')
def full_report(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone();f=[dict(x) for x in c.execute("SELECT * FROM findings WHERE assessment_id=? AND status='validated'",(aid,))];cov=[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))];hs=[dict(x) for x in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]
    if not a:raise HTTPException(404,'assessment not found')
    d=ASSESS/aid/'reports';d.mkdir(exist_ok=True);out=d/f"{a['name'].replace(' ','_')}_full_report.pdf";build_full_report(out,dict(a),f,cov,hs,['Results are limited to tested scope and states.','Environment-dependent Apple/device tests may remain blocked.'])
    return FileResponse(out,media_type='application/pdf',filename=out.name)

class TargetCheckRequest(BaseModel): target_id:str
@app.post('/api/assessments/{aid}/cors-check')
async def target_cors(aid:str,x:TargetCheckRequest):
    with conn() as c:t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone();a=c.execute('SELECT transport FROM assessments WHERE id=?',(aid,)).fetchone()
    if not t:raise HTTPException(403,'target not active')
    tr=json.loads(a['transport'] or '{}');r=await cors_check(t['url'],tr.get('proxy_url') if tr.get('mode')=='burp' else None,tr.get('verify_tls',True));return {'data':r.model_dump()}
@app.post('/api/assessments/{aid}/tls-check')
def target_tls(aid:str,x:TargetCheckRequest):
    with conn() as c:t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone()
    if not t:raise HTTPException(403,'target not active')
    return {'data':tls_certificate(t['url']).model_dump()}

@app.post('/api/assessments/{aid}/targets/{tid}/web-scan')
async def target_web_scan(aid:str,tid:str):
    """Passive HTTP/CORS/TLS probe of a confirmed target -> candidate hypotheses (target-scoped) + coverage."""
    import httpx
    from urllib.parse import urlparse
    from backend.app import net_hypotheses
    with conn() as c:
        t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(tid,aid)).fetchone()
        a=c.execute('SELECT transport FROM assessments WHERE id=?',(aid,)).fetchone()
    if not t:raise HTTPException(403,'target not active')
    tr=json.loads((a['transport'] if a else None) or '{}');proxy=tr.get('proxy_url') if tr.get('mode')=='burp' else None;verify=tr.get('verify_tls',True)
    url=t['url'];probes={}
    def _save(kind,facts):
        p=ASSESS/aid/'evidence'/'raw'/f'{uid("WEB")}.json';p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(facts,indent=2,default=str));eid=uid('EV')
        with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'web-{kind}',redact_text(f'{kind} on {t["host"]}'),str(p),sha256(p),now()))
        return eid
    try:
        async with httpx.AsyncClient(proxy=proxy,verify=verify,follow_redirects=False,timeout=20) as cl:r=await cl.get(url)
        hf={'url':url,'is_https':urlparse(url).scheme=='https','status':r.status_code,'headers':dict(r.headers),'set_cookie':r.headers.get_list('set-cookie')}
        probes['http']=(_save('http',hf),hf)
    except Exception as e:emit(aid,'error','web-scan http failed',{'error':str(e)})
    try:
        cr=await cors_check(url,proxy,verify)
        if cr.facts:probes['cors']=(_save('cors',cr.facts),cr.facts)
    except Exception as e:emit(aid,'error','web-scan cors failed',{'error':str(e)})
    try:
        tz=tls_certificate(url)
        if tz.facts:probes['tls']=(_save('tls',tz.facts),tz.facts)
    except Exception as e:emit(aid,'error','web-scan tls failed',{'error':str(e)})
    hyps,touches=net_hypotheses.derive(probes);created=[]
    with conn() as c:
        seed_coverage(c,aid)
        for h in hyps:
            hid=uid('HYP');req='; '.join(h['facts'].get('required_evidence') or [])
            c.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(hid,aid,h['class'],h['claim'],h['status'],'Candidate from passive web scan; required evidence: '+req,now(),now(),json.dumps(h['facts']),json.dumps(h['evidence_ids']),tid,h['severity'],h['claim']))
            created.append((hid,h))
        agg={}
        for tch in touches:
            cur=agg.setdefault(tch['control'],{'status':'reviewed','ev':set(),'lim':set()})
            if tch['status']=='in_progress':cur['status']='in_progress'
            cur['ev'].update(tch['evidence_ids']);cur['lim'].add(tch['limitations'])
        for control,v in agg.items():
            row=c.execute('SELECT evidence_ids FROM coverage WHERE assessment_id=? AND control=?',(aid,control)).fetchone()
            prev=set(json.loads(row['evidence_ids']) if row and row['evidence_ids'] else [])
            c.execute('UPDATE coverage SET status=?,evidence_ids=?,limitations=? WHERE assessment_id=? AND control=?',(v['status'],json.dumps(sorted(prev|v['ev'])),' '.join(sorted(v['lim'])),aid,control))
    for hid,h in created:emit(aid,'hypothesis.created',f"{h['class']}: {h['claim']}",{'hypothesis_id':hid,'severity':h['severity'],'status':h['status'],'target_id':tid})
    return {'data':{'target_id':tid,'candidate_hypotheses':len(created),'probes':sorted(probes.keys())}}


from backend.app.ios_runtime import keychain_copy_commands,validate_keychain_set
from backend.app.hermes_cache import register_toolchain as hermes_register_toolchain,resolve as hermes_resolve
from backend.app.agent_runtime import AgentRuntime

class HermesRegisterRequest(BaseModel):
    hbc_version:int
    hbcdump_path:str
    source_ref:str
@app.post('/api/toolchains/hermes/register')
def hermes_register(x:HermesRegisterRequest):
    cache=DATA/'toolchains'/'hermes';cache.mkdir(parents=True,exist_ok=True);r=hermes_register_toolchain(cache,x.hbc_version,Path(x.hbcdump_path),x.source_ref)
    if r.status!='ok':raise HTTPException(400,r.limitations)
    return {'data':r.model_dump()}
@app.get('/api/toolchains/hermes/{version}')
def hermes_get(version:int):return {'data':hermes_resolve(DATA/'toolchains'/'hermes',version).model_dump()}

@app.get('/api/ios/keychain-copy-commands')
def ios_keychain_copy_commands(destination:str='/var/mobile/kc-snapshot'):
    return {'data':{'commands':keychain_copy_commands(destination),'note':'Run as root on the authorized test iPhone, then SCP all DB/WAL/SHM files together.'}}

class AgentSmokeRequest(BaseModel): context:dict[str,Any]={}
@app.post('/api/assessments/{aid}/agent-smoke')
async def agent_smoke(aid:str,x:AgentSmokeRequest):
    with conn() as c:a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
    if not a:raise HTTPException(404,'assessment not found')
    rt=AgentRuntime(a['model'],os.getenv('OLLAMA_URL','http://127.0.0.1:11434'));return {'data':await rt.next(x.context)}


from backend.app.recovery import recover_interrupted
from backend.app.checkpoints import ios_login_checkpoint,mac_install_checkpoint,device_capture_for
from backend.app.provider_checks import google_maps_geocode_key,firebase_auth_config
register(ToolDefinition('google_maps_key_check','1.0','Validate tested Google Maps API key behavior',True,True),google_maps_geocode_key)
register(ToolDefinition('firebase_auth_config_check','1.0','Validate tested Firebase Identity Toolkit configuration',True,True),firebase_auth_config)

class RecoveryRequest(BaseModel):
    side_effect_class:Literal['read_only','idempotent_mutation','non_idempotent_mutation','external_effect']
    idempotency_confirmed:bool=False
@app.post('/api/recovery/decision')
def recovery_decision(x:RecoveryRequest):return {'data':recover_interrupted(x.side_effect_class,x.idempotency_confirmed).__dict__}

class CheckpointRequest(BaseModel):
    kind:Literal['ios_login','mac_install']
    display_name:str
@app.post('/api/assessments/{aid}/checkpoints')
def create_checkpoint(aid:str,x:CheckpointRequest):
    cp=ios_login_checkpoint(x.display_name) if x.kind=='ios_login' else mac_install_checkpoint(x.display_name)
    with conn() as c:c.execute('INSERT INTO checkpoints(id,assessment_id,run_id,hypothesis_id,kind,title,instructions,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(cp['id'],aid,None,None,cp['kind'],cp['title'],json.dumps({'steps':cp.get('steps'),'captures':cp.get('captures'),'secret_required':cp.get('secret_required')}),'waiting',now(),now()))
    emit(aid,'checkpoint.required',cp['title'],cp);return {'data':cp}

@app.get('/api/assessments/{aid}/checkpoints')
def list_checkpoints(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM checkpoints WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}

@app.post('/api/assessments/{aid}/checkpoints/{cpid}/evidence')
async def checkpoint_evidence(aid:str,cpid:str,file:UploadFile=File(...)):
    with conn() as c:cp=c.execute('SELECT * FROM checkpoints WHERE id=? AND assessment_id=?',(cpid,aid)).fetchone()
    if not cp:raise HTTPException(404,'checkpoint not found')
    safe=Path(file.filename or 'capture.bin').name; dst=ASSESS/aid/'evidence'/'raw'/f'{uid("CAP")}_{safe}';dst.parent.mkdir(parents=True,exist_ok=True)
    with open(dst,'wb') as f:
        while b:=await file.read(1024*1024):f.write(b)
    eid=uid('EV');hid=cp['hypothesis_id']
    with conn() as c:
        c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,'device-capture',f'Device/runtime capture for checkpoint {cpid}: {safe}',str(dst),sha256(dst),now()))
        if hid:  # link the human-captured evidence to the hypothesis the checkpoint was raised for
            row=c.execute('SELECT evidence_ids FROM hypotheses WHERE id=?',(hid,)).fetchone()
            ev=sorted(set(json.loads(row['evidence_ids']) if row and row['evidence_ids'] else [])|{eid})
            c.execute('UPDATE hypotheses SET evidence_ids=?,status=?,updated_at=? WHERE id=?',(json.dumps(ev),'needs_work',now(),hid))
        c.execute('UPDATE checkpoints SET status=?,updated_at=? WHERE id=?',('satisfied',now(),cpid))
    emit(aid,'checkpoint.satisfied',f'Checkpoint {cpid} satisfied with captured evidence',{'checkpoint_id':cpid,'evidence_id':eid,'hypothesis_id':hid})
    return {'data':{'evidence_id':eid,'checkpoint_id':cpid,'hypothesis_id':hid,'satisfied':True,'resume_hint':'POST /api/runs/{run_id}/resume to continue validation'}}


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

class ToolInvokeRequest(BaseModel):
    arguments:dict[str,Any]={}
    target_id:str|None=None
@app.post('/api/assessments/{aid}/tools/{tool_name}/invoke')
async def invoke_tool(aid:str,tool_name:str,x:ToolInvokeRequest):
    allowed=True
    if x.target_id:
        with conn() as c:allowed=bool(c.execute("SELECT 1 FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone())
    try:r=await invoke_registered_tool(tool_name,x.arguments,allowed)
    except (ExecutionError,KeyError,TypeError) as e:raise HTTPException(400,str(e))
    path=ASSESS/aid/'evidence'/'raw'/f'{uid("TOOL")}.json';path.write_text(json.dumps(r,indent=2,default=str));eid=uid('EV')
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'tool-{tool_name}',f'{tool_name} execution',str(path),sha256(path),now()))
    emit(aid,'tool.completed',f'{tool_name} completed',{'evidence_id':eid,'fingerprint':r['fingerprint']});return {'data':{'evidence_id':eid,**r}}

class StateRequest(BaseModel): platform:Literal['ios','macos']; state:str
@app.post('/api/assessments/{aid}/runtime-state')
def runtime_state(aid:str,x:StateRequest):
    try:s=validate_state(x.platform,x.state)
    except ValueError as e:raise HTTPException(400,str(e))
    emit(aid,'runtime.state',f"Runtime state {x.state}: {s['description']}",s);return {'data':s}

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
    n=_resolve_satisfied_checkpoints(aid)                            # device-validated leads close their own checkpoints
    if n:emit(aid,'checkpoint.satisfied',f'{n} checkpoint(s) auto-resolved by on-device evidence',{'count':n})
    paused=bool(_raise_device_checkpoints(aid,rid))                  # remaining device-bound leads -> checkpoints (every exit path)
    with conn() as c:
        seed_coverage(c,aid)                                         # COVERAGE_REVIEW
        rows=c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,)).fetchall()
        findings=correlate_hypotheses(_hyp_dicts(rows))              # CORRELATE (validated only) — always runs
        for f in findings:
            c.execute('INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)',(f['id'],aid,f['title'],f['severity'],'validated',f['description'],json.dumps(f['evidence_ids']),now()))
        if paused:                                                   # unresolved leads await human device/analyst capture
            c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('paused','WAIT_CHECKPOINT',now(),rid))
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('awaiting_evidence',now(),aid))
            state.phase='WAIT_CHECKPOINT';state.status='paused'
        else:
            c.execute('UPDATE runs SET status=?,phase=?,updated_at=? WHERE id=?',('complete','COMPLETE',now(),rid))
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('complete',now(),aid))
            state.phase='COMPLETE';state.status='complete'
        c.execute('INSERT OR REPLACE INTO graph_states VALUES(?,?,?,?)',(rid,aid,state.to_json(),now()))
    emit(aid,'run.state','Assessment loop paused for human evidence capture' if paused else 'Assessment loop complete',{'run_id':rid,'findings':len(findings),'awaiting_capture':bool(paused)})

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

def _raise_device_checkpoints(aid,rid):
    """For every still-open static candidate whose class can only be proven by a device/analyst capture and
    that has no checkpoint yet, create a 'waiting' checkpoint spelling out the capture. Returns the count."""
    raised=0
    with conn() as c:
        open_c=[dict(x) for x in c.execute("SELECT * FROM hypotheses WHERE assessment_id=? AND target_id IS NULL AND status IN ('discovered','needs_work','unvalidated')",(aid,))]
        have={r['hypothesis_id'] for r in c.execute("SELECT hypothesis_id FROM checkpoints WHERE assessment_id=? AND hypothesis_id IS NOT NULL",(aid,))}
    for h in open_c:
        if h['id'] in have:continue
        spec=device_capture_for(h['class'])
        if not spec:continue
        facts=json.loads(h['facts']) if h['facts'] else {}
        cpid=uid('CHK')
        instr=json.dumps({'reason':spec['title'],'required_evidence':facts.get('required_evidence'),'steps':spec['steps'],'captures':spec['captures'],'hypothesis_class':h['class']})
        with conn() as c:c.execute('INSERT INTO checkpoints(id,assessment_id,run_id,hypothesis_id,kind,title,instructions,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(cpid,aid,rid,h['id'],spec['kind'],spec['title'],instr,'waiting',now(),now()))
        emit(aid,'checkpoint.required',spec['title'],{'checkpoint_id':cpid,'hypothesis_id':h['id'],'hypothesis_class':h['class'],'captures':spec['captures'],'run_id':rid})
        raised+=1
    return raised

async def agent_loop(aid,rid):
    with conn() as c:a=c.execute('SELECT model FROM assessments WHERE id=?',(aid,)).fetchone()
    runtime=AgentRuntime((a['model'] if a else 'qwen3-14b:40k'),os.getenv('OLLAMA_URL','http://127.0.0.1:11434'))
    await agent_loop_core(aid,rid,runtime)

app.mount('/',StaticFiles(directory=str(ROOT/'frontend'),html=True),name='frontend')
