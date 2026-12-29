import os, tempfile, asyncio
os.environ['APPLE_APPSEC_DATA'] = tempfile.mkdtemp()
from fastapi.testclient import TestClient
from backend.app.main import app, agent_loop_core, conn, uid, now
from backend.app.budgets import Usage, Budget
from backend.app.tool_registry import register, ToolDefinition, TOOLS
from backend.app.engine import ToolResult
from backend.app import capabilities

c = TestClient(app)


def _register_dummy():
    def dummy(**kw):
        return ToolResult(status='ok', facts={'probed': True})
    register(ToolDefinition('dummy_probe', '1.0', 'offline test probe', network=False,
                            scope_required=False, side_effect_class='read_only'), dummy)


class StubRuntime:
    """Stands in for AgentRuntime: returns scripted decisions, no Ollama."""
    def __init__(self, script):
        self.script = list(script)
        self.usage = Usage()
        self.budget = Budget()

    async def next(self, context):
        if self.script:
            return {'status': 'decision', 'decision': self.script.pop(0)}
        return {'status': 'no_progress', 'reason': 'script exhausted'}


def _new_assessment_with_active_target(kind='http', url='https://uat.example.test/api'):
    aid = c.post('/api/assessments', json={'name': 'Loop', 'environment': 'uat',
                 'model_name': 'qwen3-14b:40k', 'transport': {'mode': 'direct'}}).json()['data']['id']
    tid, rid = uid('TGT'), uid('RUN')
    with conn() as cx:
        cx.execute("INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source,decision) "
                   "VALUES(?,?,?,?,?,?,?, 'active')",
                   (tid, aid, url, 'uat.example.test', '/api', kind, 'test'))
        cx.execute("UPDATE assessments SET capability_profile='internal_disposable_uat' WHERE id=?", (aid,))
        cx.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                   (rid, aid, 'running', 'PENTEST_LOOP', 'test', now(), now()))
    return aid, tid, rid


def test_capability_profile_gates_tools():
    _register_dummy()
    assert capabilities.tool_permitted('dummy_probe', 'http', 'internal_disposable_uat')
    # read-only profile excludes idempotent-mutation tools but keeps read-only ones
    assert capabilities.tool_permitted('dummy_probe', 'http', 'read_only_prod')


def test_agent_loop_end_to_end():
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    script = [
        {'objective': 'baseline probe', 'evidence_interpretation': 'establish baseline',
         'action': 'run_tool', 'tool_name': 'dummy_probe', 'typed_arguments': {},
         'side_effect_class': 'read_only', 'concise_reason': 'run probe'},
        {'objective': 'unauth read', 'evidence_interpretation': 'probe shows cross-user read',
         'action': 'update_hypothesis',
         'typed_arguments': {'class': 'BROKEN_AUTH', 'claim': 'Unauthenticated caller reads records',
                             'facts': {'reproduction': 'documented steps', 'confirmed_impact': 'cross-user read',
                                       'realistic_attacker_path': 'network attacker', 'client_reproducible': 'yes',
                                       'impact': {'cross_user_data': True}}},
         'side_effect_class': 'read_only', 'concise_reason': 'record validated hypothesis'},
        {'objective': 'done', 'evidence_interpretation': 'coverage reached', 'action': 'finish_phase',
         'side_effect_class': 'read_only', 'concise_reason': 'finish'},
    ]
    asyncio.run(agent_loop_core(aid, rid, StubRuntime(script)))

    ev = c.get(f'/api/assessments/{aid}/evidence').json()['data']
    assert any(e['kind'] == 'tool-dummy_probe' for e in ev), 'tool evidence recorded'
    hyp = c.get(f'/api/assessments/{aid}/hypotheses').json()['data']
    assert any(h['status'] == 'validated' for h in hyp), 'hypothesis passed the 6 gates'
    finds = c.get(f'/api/assessments/{aid}/findings').json()['data']
    assert len(finds) >= 1 and finds[0]['status'] == 'validated', 'validated hypothesis correlated to a finding'
    runs = c.get(f'/api/assessments/{aid}/runs').json()['data']
    assert any(r['status'] == 'complete' and r['phase'] == 'COMPLETE' for r in runs)


def test_disallowed_side_effect_forces_checkpoint():
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    # external_effect is outside internal_disposable_uat's allow-set -> must pause for a human
    script = [
        {'objective': 'destructive', 'evidence_interpretation': 'x', 'action': 'run_tool',
         'tool_name': 'dummy_probe', 'typed_arguments': {}, 'side_effect_class': 'external_effect',
         'concise_reason': 'attempt external effect'},
    ]
    asyncio.run(agent_loop_core(aid, rid, StubRuntime(script)))
    runs = c.get(f'/api/assessments/{aid}/runs').json()['data']
    assert any(r['status'] == 'paused' for r in runs), 'run paused awaiting human checkpoint'
    # no tool evidence should have been captured
    ev = c.get(f'/api/assessments/{aid}/evidence').json()['data']
    assert not any(e['kind'] == 'tool-dummy_probe' for e in ev)


def test_host_escape_is_blocked_by_server_owned_url():
    from backend.app.main import resolve_args
    from backend.app.engine import PentesterDecision
    register(ToolDefinition('cors_check', '1.0', 'net', network=True, scope_required=True,
                            side_effect_class='read_only'), lambda **k: None) if 'cors_check' not in TOOLS else None
    d = PentesterDecision(objective='x', evidence_interpretation='y', action='run_tool',
                          tool_name='cors_check', typed_arguments={'url': 'https://evil.example/'},
                          concise_reason='z')
    target = {'id': 'T', 'url': 'https://uat.example.test/api', 'host': 'uat.example.test', 'kind': 'http'}
    args = resolve_args(d, target, {'mode': 'direct'})
    assert args['url'] == 'https://uat.example.test/api', 'server overrides model-supplied url'


def test_loop_works_static_candidate_to_validated_finding():
    import json
    _register_dummy()
    # an assessment with one active target (so scope is confirmed) and a static candidate
    aid, tid, rid = _new_assessment_with_active_target()
    cid = uid('HYP')
    with conn() as cx:
        cx.execute("INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (cid, aid, 'ATS_ARBITRARY_LOADS', 'ATS allows cleartext loads', 'discovered', '', now(), now(),
                    json.dumps({'required_evidence': ['capture a cleartext request'], 'observation': {}, 'source': 'static_analysis'}),
                    '[]', None, 'medium', 'ATS allows cleartext loads'))
    script = [
        # target work: nothing to do, finish immediately
        {'objective': 't', 'evidence_interpretation': 'no url tool needed', 'action': 'finish_phase',
         'side_effect_class': 'read_only', 'concise_reason': 'skip target'},
        # candidate work: produce evidence, then attach the gate facts to the SAME candidate id
        {'objective': 'validate ATS', 'evidence_interpretation': 'capture', 'action': 'run_tool',
         'tool_name': 'dummy_probe', 'typed_arguments': {}, 'side_effect_class': 'read_only', 'concise_reason': 'capture cleartext'},
        {'objective': 'confirm ATS', 'evidence_interpretation': 'cleartext observed', 'action': 'update_hypothesis',
         'typed_arguments': {'hypothesis_id': cid, 'facts': {'reproduction': 'steps', 'confirmed_impact': 'cleartext creds',
                             'realistic_attacker_path': 'on-path attacker', 'client_reproducible': 'yes', 'impact': {'cross_user_data': True}}},
         'side_effect_class': 'read_only', 'concise_reason': 'record proof'},
    ]
    asyncio.run(agent_loop_core(aid, rid, StubRuntime(script)))

    hyp = {h['id']: h for h in c.get(f'/api/assessments/{aid}/hypotheses').json()['data']}
    assert hyp[cid]['status'] == 'validated', 'static candidate validated once gate facts + evidence attached'
    assert hyp[cid]['class'] == 'ATS_ARBITRARY_LOADS', 'class preserved across update'
    finds = c.get(f'/api/assessments/{aid}/findings').json()['data']
    assert any(f['title'] == 'ATS allows cleartext loads' and f['status'] == 'validated' for f in finds)


def _rt(action, **kw):
    d = {'objective': 'o', 'evidence_interpretation': '', 'action': action, 'side_effect_class': 'read_only', 'concise_reason': action}
    d.update(kw);return d


def test_budget_usage_persisted_and_restored():
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('run_tool', tool_name='dummy_probe', typed_arguments={}), _rt('finish_phase')])))
    b = c.get(f'/api/assessments/{aid}/budgets').json()['data']
    assert b['usage']['tool_attempts'] >= 1, 'usage persisted with the graph state'
    # a fresh runtime resuming the same run inherits the spent budget
    rt2 = StubRuntime([_rt('finish_phase')])
    asyncio.run(agent_loop_core(aid, rid, rt2))
    assert rt2.usage.tool_attempts >= 1, 'budget restored on resume'


def test_budget_enforced_stops_loop():
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    rt = StubRuntime([_rt('run_tool', tool_name='dummy_probe', typed_arguments={})] * 5)
    rt.budget.max_tool_attempts = 1
    asyncio.run(agent_loop_core(aid, rid, rt))
    assert rt.usage.tool_attempts == 1, 'loop halts once the tool-attempt budget is spent'


def test_checkpoint_device_capture_resume_validates():
    import json
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    cid = uid('HYP')
    with conn() as cx:
        cx.execute("INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (cid, aid, 'INSECURE_LOCAL_STORAGE', 'auth token stored in plist', 'discovered', '', now(), now(),
                    json.dumps({'required_evidence': ['pull the app container off a device'], 'source': 'static_analysis'}),
                    '[]', None, 'low', 'auth token stored in plist'))
    # the model needs a device, so it raises a checkpoint on the candidate
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('finish_phase'), _rt('human_checkpoint', objective='capture the app data container from a jailbroken device')])))
    cps = c.get(f'/api/assessments/{aid}/checkpoints').json()['data']
    assert len(cps) == 1 and cps[0]['status'] == 'waiting' and cps[0]['hypothesis_id'] == cid

    # a human captures the evidence on the authorized device and uploads it
    up = c.post(f'/api/assessments/{aid}/checkpoints/{cps[0]["id"]}/evidence',
                files={'file': ('container.tar', b'RAWDEVICEBYTES', 'application/octet-stream')})
    assert up.status_code == 200 and up.json()['data']['satisfied'] and up.json()['data']['hypothesis_id'] == cid
    cps2 = {x['id']: x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data']}
    assert cps2[cps[0]['id']]['status'] == 'satisfied'

    # resume: the candidate now carries the device capture, so the model can close the gates
    with conn() as cx:
        cx.execute("UPDATE runs SET status='running' WHERE id=?", (rid,))
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('finish_phase'),
        _rt('update_hypothesis', typed_arguments={'hypothesis_id': cid, 'facts': {
            'reproduction': 'pull container, read plist', 'confirmed_impact': 'session token recovered at rest',
            'realistic_attacker_path': 'device theft', 'client_reproducible': 'yes', 'impact': {'account_takeover': True}}})])))
    hyp = {h['id']: h for h in c.get(f'/api/assessments/{aid}/hypotheses').json()['data']}
    assert hyp[cid]['status'] == 'validated', 'candidate validated after the captured evidence + gate facts'
    assert any(f['status'] == 'validated' for f in c.get(f'/api/assessments/{aid}/findings').json()['data'])


def _static_only_assessment():
    aid = c.post('/api/assessments', json={'name': 'StaticOnly', 'environment': 'uat',
                 'model_name': 'qwen3-14b:40k', 'transport': {'mode': 'direct'}}).json()['data']['id']
    rid = uid('RUN')
    with conn() as cx:
        cx.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)', (rid, aid, 'running', 'PENTEST_LOOP', 'test', now(), now()))
    return aid, rid


def _static_candidate(aid, klass='ATS_ARBITRARY_LOADS'):
    import json
    cid = uid('HYP')
    with conn() as cx:
        cx.execute("INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (cid, aid, klass, 'ATS allows cleartext loads', 'discovered', '', now(), now(),
                    json.dumps({'required_evidence': ['capture a cleartext request'], 'source': 'static_analysis'}),
                    '[]', None, 'medium', 'ATS allows cleartext loads'))
    return cid


def test_agent_run_guard_allows_authorized_static_only():
    _register_dummy()
    aid, _ = _static_only_assessment()
    # nothing authorized yet -> rejected
    assert c.post(f'/api/assessments/{aid}/agent-run').status_code == 400
    # confirm scope (no targets) authorizes the artifact; a static candidate gives the loop work
    assert c.put(f'/api/assessments/{aid}/scope', json={'targets': []}).status_code == 200
    _static_candidate(aid)
    r = c.post(f'/api/assessments/{aid}/agent-run')
    assert r.status_code == 200, 'static-only assessment can start once scope is confirmed'
    # the endpoint spawns a real background loop; cancel it so it cannot race later tests
    c.post(f"/api/runs/{r.json()['data']['run_id']}/cancel")


def test_static_candidate_validates_with_artifact_scope_no_target():
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})   # authorize the artifact (scope_version -> 1)
    cid = _static_candidate(aid)
    # no URL targets exist: the loop goes straight to the candidate and the in-scope gate is met by artifact authorization
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('run_tool', tool_name='dummy_probe', typed_arguments={}),
        _rt('update_hypothesis', typed_arguments={'hypothesis_id': cid, 'facts': {
            'reproduction': 'steps', 'confirmed_impact': 'cleartext creds', 'realistic_attacker_path': 'on-path',
            'client_reproducible': 'yes', 'impact': {'cross_user_data': True}}})])))
    hyp = {h['id']: h for h in c.get(f'/api/assessments/{aid}/hypotheses').json()['data']}
    assert hyp[cid]['status'] == 'validated', 'static candidate validates without any URL target when the artifact is in scope'
    assert any(f['status'] == 'validated' for f in c.get(f'/api/assessments/{aid}/findings').json()['data'])


def test_checkpoints_and_budget_endpoints_serve_ui():
    _register_dummy()
    aid, _ = _static_only_assessment()
    assert c.get(f'/api/assessments/{aid}/checkpoints').json()['data'] == []
    b = c.get(f'/api/assessments/{aid}/budgets').json()['data']
    assert 'usage' in b and 'limits' in b and 'exhausted' in b
    assert c.get(f'/api/assessments/{aid}/full-report').status_code == 200  # GET now serves the full PDF


def test_web_scan_requires_active_target():
    aid, tid, rid = _new_assessment_with_active_target()
    # unknown target id -> refused, no network performed
    assert c.post(f'/api/assessments/{aid}/targets/NOPE/web-scan').status_code == 403


def test_upload_rejects_oversized_artifact(monkeypatch):
    monkeypatch.setenv('APPLE_APPSEC_MAX_UPLOAD', '10')
    aid = c.post('/api/assessments', json={'name': 'big', 'environment': 'uat'}).json()['data']['id']
    r = c.post(f'/api/assessments/{aid}/artifacts', files={'file': ('x.ipa', b'0123456789ABCDEF')})
    assert r.status_code == 413


def test_unresolved_static_candidate_auto_raises_device_checkpoint():
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    cid = _static_candidate(aid, klass='INSECURE_LOCAL_STORAGE')
    # the model finishes WITHOUT producing device evidence -> candidate stays needs_work
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([_rt('finish_phase')])))
    # a device checkpoint was auto-raised for the unresolved lead, with capture instructions
    cps = c.get(f'/api/assessments/{aid}/checkpoints').json()['data']
    mine = [x for x in cps if x['hypothesis_id'] == cid]
    assert len(mine) == 1
    import json
    instr = json.loads(mine[0]['instructions'])
    assert instr['hypothesis_class'] == 'INSECURE_LOCAL_STORAGE' and instr['steps'] and instr['captures']
    # the run paused for human capture rather than completing
    run = c.get(f'/api/assessments/{aid}/runs').json()['data'][0]
    assert run['status'] == 'paused'


def test_no_checkpoint_for_validated_candidate():
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    cid = _static_candidate(aid, klass='ATS_ARBITRARY_LOADS')
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('run_tool', tool_name='dummy_probe', typed_arguments={}),
        _rt('update_hypothesis', typed_arguments={'hypothesis_id': cid, 'facts': {
            'reproduction': 'steps', 'confirmed_impact': 'cleartext creds', 'realistic_attacker_path': 'on-path',
            'client_reproducible': 'yes', 'impact': {'security_control_bypass': True}}}),
        _rt('finish_phase')])))
    # validated -> becomes a finding, and NO checkpoint is raised for it
    cps = [x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data'] if x['hypothesis_id'] == cid]
    assert cps == []
    assert any(f for f in c.get(f'/api/assessments/{aid}/findings').json()['data'])


def test_halt_path_still_raises_device_checkpoints():
    # regression: a loop that HALTS (model returns a non-decision) must still sweep open leads into
    # checkpoints, not finalize as 'complete' with no next action (the bug seen in a live qwen run)
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    cid = _static_candidate(aid, klass='OVERBROAD_ENTITLEMENT')
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([])))   # empty script -> no_progress -> halt
    cps = [x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data'] if x['hypothesis_id'] == cid]
    assert len(cps) == 1 and cps[0]['status'] == 'waiting'
    assert c.get(f'/api/assessments/{aid}/runs').json()['data'][0]['status'] == 'paused'
