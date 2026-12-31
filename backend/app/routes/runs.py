"""Run + orchestration routes: passive analysis, run create/list, the autonomous agent run, deep
passive (static candidate generation), the full staged orchestration, run pause/resume/cancel, the
run graph state machine, the agent smoke test, and runtime-state recording.

The agent loop itself (agent_loop / agent_loop_core) and the stage workers stay in main (service
layer, imported below); `_orchestrate` moved here because it drives the agent_run/deep_passive
handlers directly."""
from __future__ import annotations
import asyncio, json, os
from fastapi import APIRouter, HTTPException
from backend.app.schemas import AgentSmokeRequest, StateRequest
router = APIRouter()

@router.post('/api/assessments/{aid}/passive-analysis')
async def start_passive(aid:str):
    rid=uid('RUN');t=now()
    with conn() as c:c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PASSIVE_RECON','Profile application and discover targets',t,t))
    asyncio.create_task(asyncio.to_thread(passive_worker,aid,rid))
    with conn() as c:r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
    return {'data':rowdict(r)}

@router.post('/api/assessments/{aid}/runs')
def start_run(aid:str):
    rid=uid('RUN');t=now()
    with conn() as c:
        active=c.execute("SELECT id FROM targets WHERE assessment_id=? AND decision='active'",(aid,)).fetchall()
        if not active:raise HTTPException(400,'no active targets confirmed')
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(rid,aid,'running','PENTEST_LOOP','Build hypotheses and run evidence-driven tests',t,t))
    emit(aid,'qwen.decision','Assessment pentest loop started',{'run_id':rid})
    with conn() as c:r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
    return {'data':rowdict(r)}

@router.get('/api/assessments/{aid}/runs')
def runs(aid:str):
    with conn() as c:return {'data':[dict(r) for r in c.execute('SELECT * FROM runs WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}

@router.post('/api/assessments/{aid}/agent-run')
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

@router.post('/api/assessments/{aid}/deep-passive-analysis')
async def deep_passive(aid:str):
    with conn() as c:has=bool(c.execute('SELECT 1 FROM artifacts WHERE assessment_id=?',(aid,)).fetchone())
    if not has:raise HTTPException(400,'no artifacts')
    total_candidates=await asyncio.to_thread(_deep_static,aid)
    with conn() as c:
        sv=c.execute('SELECT scope_version FROM assessments WHERE id=?',(aid,)).fetchone()
        if not (sv and (sv['scope_version'] or 0)>=1):   # never downgrade an already-authorized assessment back to scope_required
            c.execute('UPDATE assessments SET status=?,updated_at=? WHERE id=?',('scope_required',now(),aid))
    return {'data':{'completed':True,'candidate_hypotheses':total_candidates}}

@router.post('/api/assessments/{aid}/run-full')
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

@router.post('/api/runs/{rid}/pause')
def pause_run(rid:str):
    with conn() as c:
        r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
        if not r:raise HTTPException(404,'run not found')
        c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('paused',now(),rid))
    emit(r['assessment_id'],'run.state','Run paused',{'run_id':rid});return {'data':{'id':rid,'status':'paused'}}

@router.post('/api/runs/{rid}/resume')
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

@router.post('/api/runs/{rid}/cancel')
def cancel_run(rid:str):
    with conn() as c:
        r=c.execute('SELECT * FROM runs WHERE id=?',(rid,)).fetchone()
        if not r:raise HTTPException(404,'run not found')
        c.execute('UPDATE runs SET status=?,updated_at=? WHERE id=?',('cancelled',now(),rid))
    emit(r['assessment_id'],'run.state','Run cancelled',{'run_id':rid});return {'data':{'id':rid,'status':'cancelled'}}

@router.get('/api/runs/{rid}/graph-state')
def graph_state(rid:str):
    with conn() as c:r=c.execute('SELECT * FROM graph_states WHERE run_id=?',(rid,)).fetchone()
    if not r:raise HTTPException(404,'graph state not found')
    return {'data':json.loads(r['state_json'])}

@router.post('/api/runs/{rid}/graph-transition/{event}')
def graph_transition(rid:str,event:str):
    with conn() as c:r=c.execute('SELECT * FROM graph_states WHERE run_id=?',(rid,)).fetchone()
    if not r:raise HTTPException(404,'graph state not found')
    try:s=next_phase(GraphState.from_json(r['state_json']),event)
    except ValueError as e:raise HTTPException(409,str(e))
    with conn() as c:c.execute('UPDATE graph_states SET state_json=?,updated_at=? WHERE run_id=?',(s.to_json(),now(),rid))
    emit(s.assessment_id,'run.state',f'Graph transitioned to {s.phase}',{'run_id':rid,'phase':s.phase,'event':event})
    return {'data':json.loads(s.to_json())}

@router.post('/api/assessments/{aid}/agent-smoke')
async def agent_smoke(aid:str,x:AgentSmokeRequest):
    with conn() as c:a=c.execute('SELECT * FROM assessments WHERE id=?',(aid,)).fetchone()
    if not a:raise HTTPException(404,'assessment not found')
    rt=AgentRuntime(a['model'],os.getenv('OLLAMA_URL','http://127.0.0.1:11434'));return {'data':await rt.next(x.context)}

@router.post('/api/assessments/{aid}/runtime-state')
def runtime_state(aid:str,x:StateRequest):
    try:s=validate_state(x.platform,x.state)
    except ValueError as e:raise HTTPException(400,str(e))
    emit(aid,'runtime.state',f"Runtime state {x.state}: {s['description']}",s);return {'data':s}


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

# Agent loop, stage workers, graph + pipeline helpers live in main (service layer), imported at the
# bottom. agent_loop wraps agent_loop_core (which stays in main and is what tests patch/call), so a
# bare import here is fine.
from backend.app.main import (conn, now, uid, rowdict, emit,   # noqa: E402
                              agent_loop, passive_worker, AgentRuntime, GraphState,
                              next_phase, validate_state, _auto_scope, _deep_static,
                              _effective_mode, _emit_pipeline_plan, _pipeline, _run_gate,
                              _static_done)
