"""Active-probe + diagnostics routes: HTTP probe, preflight + heal, raw-request template import/list,
budget status, parameter probe, curl export, observation classification, request imports, CORS/TLS
checks, and the per-target web scan."""
from __future__ import annotations
import json, time
from pathlib import Path
from fastapi import APIRouter, HTTPException
from backend.app.schemas import (HttpProbe, RawRequestImport, ParameterProbeRequest,
                                 CurlExportRequest, ObservationClassifyRequest, TargetCheckRequest)
router = APIRouter()

@router.post('/api/assessments/{aid}/http-probe')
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

@router.get('/api/assessments/{aid}/preflight')
def preflight_endpoint(aid:str):
    with conn() as c:
        row=c.execute('SELECT mode FROM assessments WHERE id=?',(aid,)).fetchone()
        if not row:raise HTTPException(404,'assessment not found')
    p=_svc.gather_preflight(aid);out=_pf.build_checks(p,(row['mode'] or ''));out['identity']=_pf_identity(p)
    return {'data':out}

@router.post('/api/assessments/{aid}/preflight/heal')
def preflight_heal(aid:str):
    """Attempt the SAFE auto-heal actions plan_heal() selects for the current device state (start
    frida-server, …), over SSH, then re-gather and return the fresh checklist. User-initiated only."""
    with conn() as c:
        row=c.execute('SELECT mode FROM assessments WHERE id=?',(aid,)).fetchone()
        if not row:raise HTTPException(404,'assessment not found')
        dev=c.execute('SELECT * FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    mode=(row['mode'] or '');p=_svc.gather_preflight(aid);before=_pf.build_checks(p,mode)['level'];plan=_pf.plan_heal(p,mode);results=[]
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
    p2=_svc.gather_preflight(aid);after=_pf.build_checks(p2,mode);after['identity']=_pf_identity(p2)
    return {'data':{'before_level':before,'after_level':after['level'],'actions':results,'checks':after}}

@router.post('/api/assessments/{aid}/request-templates/import')
def import_request(aid:str,x:RawRequestImport):
    t=parse_raw_http(x.raw_request,x.scheme);tid=uid('REQ')
    with conn() as c:c.execute('INSERT INTO request_templates VALUES(?,?,?,?,?,?,?,?)',(tid,aid,t.method,t.url,json.dumps(t.headers),t.body,json.dumps(t.secret_handles),now()))
    emit(aid,'request.imported','HTTP request template imported',{'request_template_id':tid,'url':t.url,'secret_handle_count':len(t.secret_handles)})
    return {'data':{'id':tid,**t.model_dump()}}

@router.get('/api/assessments/{aid}/request-templates')
def request_templates(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM request_templates WHERE assessment_id=?',(aid,))]}

@router.get('/api/assessments/{aid}/budgets')
def assessment_budgets(aid:str):
    with conn() as c:row=c.execute('SELECT state_json FROM graph_states WHERE assessment_id=? ORDER BY updated_at DESC LIMIT 1',(aid,)).fetchone()
    u=(json.loads(row['state_json']).get('usage') if row else None) or {}
    usage=Usage(**{k:u.get(k,0) for k in Usage().__dict__})
    b=Budget()
    return {'data':{'limits':b.__dict__,'usage':usage.__dict__,'exhausted':check(b,usage)}}

@router.post('/api/assessments/{aid}/parameter-probe')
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

@router.post('/api/assessments/{aid}/curl-export')
def curl_export(aid:str,x:CurlExportRequest):
    return {'data':{'curl':to_curl(x.method,x.url,x.headers,x.body,True)}}

@router.post('/api/observations/classify')
def observation_classify(x:ObservationClassifyRequest):return {'data':classify_observation(x.model_dump())}

@router.post('/api/assessments/{aid}/imports/{kind}')
def structured_import(aid:str,kind:str,artifact_id:str):
    with conn() as c:a=c.execute('SELECT * FROM artifacts WHERE id=? AND assessment_id=?',(artifact_id,aid)).fetchone()
    if not a:raise HTTPException(404,'artifact not found')
    fn={'har':import_har,'postman':import_postman,'openapi':import_openapi}.get(kind)
    if not fn:raise HTTPException(400,'unknown import kind')
    r=fn(Path(a['path']));path=ASSESS/aid/'evidence'/'raw'/f'import_{kind}_{artifact_id}.json';path.write_text(json.dumps(r.model_dump(),indent=2,default=str));eid=uid('EV')
    with conn() as c:c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',(eid,aid,f'import-{kind}',f'{kind} import: {r.status}',str(path),sha256(path),now()))
    return {'data':{'evidence_id':eid,**r.model_dump()}}

@router.post('/api/assessments/{aid}/cors-check')
async def target_cors(aid:str,x:TargetCheckRequest):
    with conn() as c:t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone();a=c.execute('SELECT transport FROM assessments WHERE id=?',(aid,)).fetchone()
    if not t:raise HTTPException(403,'target not active')
    tr=json.loads(a['transport'] or '{}');r=await cors_check(t['url'],tr.get('proxy_url') if tr.get('mode')=='burp' else None,tr.get('verify_tls',True));return {'data':r.model_dump()}

@router.post('/api/assessments/{aid}/tls-check')
def target_tls(aid:str,x:TargetCheckRequest):
    with conn() as c:t=c.execute("SELECT * FROM targets WHERE id=? AND assessment_id=? AND decision='active'",(x.target_id,aid)).fetchone()
    if not t:raise HTTPException(403,'target not active')
    return {'data':tls_certificate(t['url']).model_dump()}

@router.post('/api/assessments/{aid}/targets/{tid}/web-scan')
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


# Probe/preflight/import/scan helpers live in main (service layer), imported at the bottom.
# `_svc` is the main module: gather_preflight is reached as `_svc.gather_preflight` so tests that
# monkeypatch it on main are honored.
from backend.app import main as _svc   # noqa: E402
from backend.app.main import (conn, now, uid, sha256, emit, ASSESS, VAULT, redact_text,   # noqa: E402
                              _pf, _pf_identity, _HEAL_EXEC, PAYLOADS, Budget, Usage, check,
                              parameter_probe, parse_raw_http, to_curl, classify_observation,
                              import_har, import_postman, import_openapi, cors_check,
                              tls_certificate, seed_coverage)
