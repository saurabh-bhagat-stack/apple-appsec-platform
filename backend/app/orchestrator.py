"""Orchestration engine: the static-analysis stage workers and the autonomous, hypothesis-driven
agent loop.

This is the heart of the platform's autonomy — discovery, deep static analysis, candidate
generation, pipeline/mode gating, the budgeted PLAN→…→CORRELATE loop, hypothesis validation, and
run finalization. It imports the leaf capability modules directly; the few things that still live
in `main` (the MCP tool catalog, device-arg assembly, bypass fall-through) are imported at the
bottom so this module can be imported before `main`. `main` re-exports every name here, so routes
and tests keep importing them from `backend.app.main`.
"""
from __future__ import annotations
import asyncio, json, os
from pathlib import Path
from backend.app import capabilities
from backend.app import pipeline as _pipeline
from backend.app import research as _research
from backend.app import tool_schemas
from backend.app.db import conn, now, uid, sha256, emit, ASSESS
from backend.app.redaction import redact_text
from backend.app.tool_registry import catalog
from backend.app.validation import evaluate_hypothesis
from backend.app.engine import analyze_artifact, PentesterDecision
from backend.app.coverage import seed_coverage
from backend.app.graph_runtime import GraphState
from backend.app.secrets import VAULT
from backend.app.budgets import Budget, check
from backend.app.findings import correlate_hypotheses, severity_for
from backend.app.agent_runtime import AgentRuntime
from backend.app.tool_executor import invoke as invoke_registered_tool, ExecutionError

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

def _artifact_ctx(aid):
    """Resolution context for the static battery tools: the assessment's already-extracted build.
    The SERVER supplies the workspace root (and the located Info.plist / privacy manifest / app bundle /
    JS-bundle directory), exactly as the deep-static pass locates them — the model never supplies a path,
    so an analyzer can only ever run against this assessment's confirmed build. Returns None if no build
    has been extracted yet."""
    if not aid:return None
    with conn() as c:
        arts=[dict(x) for x in c.execute('SELECT id FROM artifacts WHERE assessment_id=?',(aid,))]
    root=next((ws for ar in arts if (ws:=ASSESS/aid/'workspace'/ar['id']).exists()),None)
    if root is None:return None
    jsbundle=next((p for p in root.rglob('main.jsbundle')),None)
    return {'root':root,
            'info':next((p for p in root.rglob('Info.plist')),None),
            'xcprivacy':next((p for p in root.rglob('*.xcprivacy')),None),
            'app':next((p for p in root.rglob('*.app') if p.is_dir()),None),
            'jsbundle_dir':(jsbundle.parent if jsbundle else None)}

def resolve_args(d,target,transport,aid=None):
    """Build the tool's kwargs from the model's typed_arguments.
    SECRET-* handles are swapped for their vault values first. For network tools the
    per-tool schema validates the model's args and then injects server-owned connection
    params (url/proxy/verify); for device tools the schema validates the model's args and
    then injects the server-owned device session (engine/host/user/password/out); for the
    static battery (artifact) tools the server injects the extracted-build paths (root/out and
    the located bundle files) — so the model can never escape the confirmed target host/device/
    build or pass a kwarg the tool rejects (the static analyzers take no model args at all)."""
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
    if tool_schemas.is_artifact_tool(name):
        ctx=_artifact_ctx(aid) or {}
        if 'out' in {v for v in tool_schemas.ARTIFACT_TOOL_SCHEMAS[name]['inject'].values()}:
            op=ASSESS/(aid or '_')/'evidence'/'raw'/f'{uid("ART")}.json';op.parent.mkdir(parents=True,exist_ok=True)
            ctx={**ctx,'out':op}
        return tool_schemas.build_artifact_args(name,args,ctx)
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
                    # Charge the failed attempt and feed it back, so the loop LEARNS from the failure
                    # instead of silently repeating the same broken call: the error becomes an
                    # observation the next turn sees, and the attempt counts against the budget.
                    u=getattr(runtime,'usage',None)
                    if u:
                        u.tool_attempts=getattr(u,'tool_attempts',0)+1
                        u.tool_failures=getattr(u,'tool_failures',0)+1
                    fail={'status':'error','facts':{},'limitations':[f'{type(e).__name__}: {str(e)[:280]}']}
                    _record_observation(state,d.tool_name or '?',d,fail)
                    state.completed_tool_fingerprints.append(f'failed:{d.tool_name}:{redact_text(str(e))[:120]}')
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
        attempts=0;prev_ev=0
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
            # No-progress accounting: a turn makes progress if it produced new evidence or advanced a
            # hypothesis (update/close/finish/checkpoint). A failing or inert tool call grows neither,
            # so the streak climbs until the max_no_progress_turns budget halts a spinning loop — the
            # guard was previously dead (never incremented).
            if _u is not None:
                progressed=(len(evidence_list)>prev_ev) or (d.action in ('update_hypothesis','close_hypothesis','finish_phase','human_checkpoint'))
                _u.no_progress_turns=0 if progressed else getattr(_u,'no_progress_turns',0)+1
            prev_ev=len(evidence_list)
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


# The MCP tool catalog, device-arg assembly, and bypass fall-through still live in main; imported at
# the bottom so this module stays importable before main (handler bodies resolve them at call time).
from backend.app.main import mcp_tool_catalog, _build_device_args, _maybe_bypass_fallthrough   # noqa: E402
