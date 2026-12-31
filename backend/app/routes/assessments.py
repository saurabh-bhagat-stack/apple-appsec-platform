"""Assessment lifecycle + inputs: create/list/get/delete, artifact upload/list, analysis status,
target listing, scope confirmation, the live event stream, and the audit log."""
from __future__ import annotations
import os, json, shutil, sqlite3, asyncio
from pathlib import Path
from fastapi import APIRouter, HTTPException, UploadFile, File
from fastapi.responses import StreamingResponse
from backend.app.schemas import AssessmentCreate, ScopeConfirm
router = APIRouter()

@router.post('/api/assessments')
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

@router.get('/api/assessments')
def list_assessments():
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM assessments ORDER BY created_at DESC')]}

@router.get('/api/assessments/{aid}')
def get_assessment(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
        if not a:raise HTTPException(404,'assessment not found')
        return {'data':dict(a)}

@router.post('/api/assessments/{aid}/artifacts')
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

@router.get('/api/assessments/{aid}/artifacts')
def artifacts(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM artifacts WHERE assessment_id=?',(aid,))]}

@router.get('/api/assessments/{aid}/analysis')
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

@router.get('/api/assessments/{aid}/targets')
def list_targets(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM targets WHERE assessment_id=? ORDER BY host,base_path',(aid,))]}

@router.put('/api/assessments/{aid}/scope')
def confirm_scope(aid:str,x:ScopeConfirm):
    with conn() as c:
        for d in x.targets:c.execute('UPDATE targets SET decision=? WHERE id=? AND assessment_id=?',(d.decision,d.target_id,aid))
        c.execute('UPDATE assessments SET scope_version=scope_version+1,status=?,capability_profile=?,updated_at=? WHERE id=?',('ready',x.capability_profile,now(),aid))
    emit(aid,'scope.confirmed','Assessment scope confirmed',{'profile':x.capability_profile})
    return {'data':{'confirmed':True}}

@router.get('/api/assessments/{aid}/events')
async def event_stream(aid:str):
    async def gen():
        with conn() as c: old=[dict(r) for r in c.execute('SELECT * FROM events WHERE assessment_id=? ORDER BY seq',(aid,))]
        for e in old: yield f"data: {json.dumps(e)}\n\n"
        q=EVENTS.setdefault(aid,asyncio.Queue())
        while True:
            try:e=await asyncio.wait_for(q.get(),15);yield f"data: {json.dumps(e)}\n\n"
            except asyncio.TimeoutError:yield ': keepalive\n\n'
    return StreamingResponse(gen(),media_type='text/event-stream')

@router.get('/api/assessments/{aid}/audit')
def audit(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM events WHERE assessment_id=? ORDER BY seq DESC LIMIT 2000',(aid,))]}

@router.delete('/api/assessments/{aid}')
def delete_assessment(aid:str):
    with conn() as c:
        if c.execute("SELECT 1 FROM runs WHERE assessment_id=? AND status='running'",(aid,)).fetchone():raise HTTPException(409,'cannot delete an active assessment')
        for t in ['reports','coverage','findings','hypotheses','evidence','runs','targets','artifacts','events']:
            try:c.execute(f'DELETE FROM {t} WHERE assessment_id=?',(aid,))
            except sqlite3.OperationalError:pass
        c.execute('DELETE FROM assessments WHERE id=?',(aid,))
    shutil.rmtree(ASSESS/aid,ignore_errors=True);return {'data':{'deleted':True}}


# Assessment/scope/analysis helpers live in main (service layer), imported at the bottom.
from backend.app.main import (conn, now, uid, rowdict, emit, sha256, ASSESS, EVENTS,   # noqa: E402
                              detect_type, default_model, default_provider, _start_static_pass)
