"""Results + reporting routes: evidence/hypotheses/candidates/findings listings, evidence download,
coverage/pipeline/ledger, report generation, hypothesis validation, candidate coverage seed,
finding correlation, the full report, and the assessment export bundle."""
from __future__ import annotations
import json
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
router = APIRouter()

@router.get('/api/assessments/{aid}/evidence')
def evidence(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM evidence WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}

@router.get('/api/assessments/{aid}/hypotheses')
def hypotheses(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]}

@router.get('/api/assessments/{aid}/candidates')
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

@router.get('/api/assessments/{aid}/findings')
def findings(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM findings WHERE assessment_id=?',(aid,))]}

@router.get('/api/evidence/{eid}/download')
def download_evidence(eid:str):
    with conn() as c:e=c.execute('SELECT path FROM evidence WHERE id=?',(eid,)).fetchone()
    if not e:raise HTTPException(404,'evidence not found')
    return FileResponse(e['path'])

@router.get('/api/assessments/{aid}/coverage')
def get_coverage(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))]}

@router.get('/api/assessments/{aid}/pipeline')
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

@router.get('/api/assessments/{aid}/ledger')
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

@router.post('/api/assessments/{aid}/reports')
def create_report(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone();finds=[dict(x) for x in c.execute("SELECT * FROM findings WHERE assessment_id=? AND status='validated'",(aid,))];cov=[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))]
    if not a:raise HTTPException(404,'assessment not found')
    path=ASSESS/aid/'reports';path.mkdir(exist_ok=True);pdf=path/f"{a['name'].replace(' ','_')}_report.pdf";build_pdf(pdf,dict(a),finds,cov,['Report is limited to the tested artifacts, targets, roles and runtime states.'])
    rid=uid('RPT');
    with conn() as c:c.execute('INSERT INTO reports VALUES(?,?,?,?,?,?)',(rid,aid,'pdf',str(pdf),sha256(pdf),now()))
    return FileResponse(pdf,media_type='application/pdf',filename=pdf.name)

@router.get('/api/assessments/{aid}/reports')
def list_reports(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM reports WHERE assessment_id=?',(aid,))]}

@router.post('/api/assessments/{aid}/validate-hypotheses')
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

@router.post('/api/assessments/{aid}/coverage/seed')
def coverage_seed(aid:str):
    with conn() as c: seed_coverage(c,aid)
    return get_coverage(aid)

@router.post('/api/assessments/{aid}/correlate-findings')
def correlate_findings_endpoint(aid:str):
    with conn() as c:
        rows=c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,)).fetchall()
        findings=correlate_hypotheses(_hyp_dicts(rows))  # correlate_hypotheses only emits validated ones
        for f in findings:
            c.execute('INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)',(f['id'],aid,f['title'],f['severity'],'validated',f['description'],json.dumps(f['evidence_ids']),now()))
    return {'data':findings}

@router.post('/api/assessments/{aid}/export')
def archive_export(aid:str,include_raw:bool=False):
    path=ASSESS/aid/'reports';path.mkdir(exist_ok=True);out=path/f'{aid}_assessment.zip';r=export_assessment(DATA,aid,out,include_raw)
    if r.status!='ok':raise HTTPException(400,r.limitations)
    return FileResponse(out,media_type='application/zip',filename=out.name)

@router.get('/api/assessments/{aid}/full-report')
@router.post('/api/assessments/{aid}/full-report')
def full_report(aid:str):
    with conn() as c:
        a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone();f=[dict(x) for x in c.execute("SELECT * FROM findings WHERE assessment_id=? AND status='validated'",(aid,))];cov=[dict(x) for x in c.execute('SELECT * FROM coverage WHERE assessment_id=?',(aid,))];hs=[dict(x) for x in c.execute('SELECT * FROM hypotheses WHERE assessment_id=?',(aid,))]
    if not a:raise HTTPException(404,'assessment not found')
    d=ASSESS/aid/'reports';d.mkdir(exist_ok=True);out=d/f"{a['name'].replace(' ','_')}_full_report.pdf";build_full_report(out,dict(a),f,cov,hs,['Results are limited to tested scope and states.','Environment-dependent Apple/device tests may remain blocked.'])
    return FileResponse(out,media_type='application/pdf',filename=out.name)


# Results/reporting/coverage helpers live in main (service layer), imported at the bottom.
from backend.app.main import (conn, now, uid, sha256, ASSESS, DATA,   # noqa: E402
                              export_assessment, _hyp_dicts, correlate_hypotheses, _ledger,
                              seed_coverage, build_pdf, build_full_report, _pipeline, _tool_meta,
                              evaluate_hypothesis)
