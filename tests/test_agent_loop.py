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


def _register_boom():
    def boom(**kw):
        raise RuntimeError('boom: analyzer could not run')
    register(ToolDefinition('boom_probe', '1.0', 'always fails', network=False,
                            scope_required=False, side_effect_class='read_only'), boom)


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


def test_human_pause_ack_resumes_and_validates():
    # A genuine human pause (the model's human_checkpoint for an action no tool can do) is NOT satisfied by
    # uploading evidence (that path is gone). The human acknowledges it, the run resumes, and the agent's
    # own capture on resume validates the lead.
    import json
    _register_dummy()
    aid, tid, rid = _new_assessment_with_active_target()
    cid = uid('HYP')
    with conn() as cx:
        cx.execute("INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (cid, aid, 'INSECURE_LOCAL_STORAGE', 'auth token stored in plist', 'discovered', '', now(), now(),
                    json.dumps({'required_evidence': ['tap through the controlled login first'], 'source': 'static_analysis'}),
                    '[]', None, 'low', 'auth token stored in plist'))
    # the model asks for a genuine human action -> checkpoint raised, run paused
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('finish_phase'), _rt('human_checkpoint', objective='sign in with the controlled UAT account on the device')])))
    cps = c.get(f'/api/assessments/{aid}/checkpoints').json()['data']
    assert len(cps) == 1 and cps[0]['status'] == 'waiting' and cps[0]['hypothesis_id'] == cid
    assert c.get(f'/api/assessments/{aid}/runs').json()['data'][0]['status'] == 'paused'

    # the human performs the action and acknowledges it — NO file upload, and no evidence endpoint exists
    assert c.post(f'/api/assessments/{aid}/checkpoints/{cps[0]["id"]}/evidence',
                  files={'file': ('x', b'y', 'application/octet-stream')}).status_code in (404, 405)
    ack = c.post(f'/api/assessments/{aid}/checkpoints/{cps[0]["id"]}/ack')
    assert ack.status_code == 200 and ack.json()['data']['satisfied']
    cps2 = {x['id']: x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data']}
    assert cps2[cps[0]['id']]['status'] == 'satisfied'

    # resume: the agent now captures what the login unlocked and closes the gates itself
    with conn() as cx:
        cx.execute("UPDATE runs SET status='running' WHERE id=?", (rid,))
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _rt('run_tool', tool_name='dummy_probe', typed_arguments={}),   # agent captures post-login state itself
        _rt('update_hypothesis', typed_arguments={'hypothesis_id': cid, 'facts': {
            'reproduction': 'post-login, read plist from container', 'confirmed_impact': 'session token recovered at rest',
            'realistic_attacker_path': 'device theft', 'client_reproducible': 'yes', 'impact': {'account_takeover': True}}})])))
    hyp = {h['id']: h for h in c.get(f'/api/assessments/{aid}/hypotheses').json()['data']}
    assert hyp[cid]['status'] == 'validated', 'candidate validated by the agent after resume'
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


def test_agent_can_run_static_battery_tool_with_server_injected_paths():
    # Fix #1: the loop can actually CALL a (root,out) static analyzer. The server injects the
    # extracted-build root/out (and drops the model's bogus path= guess) instead of the tool
    # crashing with "unexpected keyword argument 'path'".
    import plistlib
    from backend.app.db import ASSESS
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    art_id = uid('ART')
    with conn() as cx:
        cx.execute("INSERT INTO artifacts(id,assessment_id,type,path,sha256,size,platform,created_at) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (art_id, aid, 'ipa', '/nonexistent/demo.ipa', 'x' * 64, 0, 'ios', now()))
    ws = ASSESS / aid / 'workspace' / art_id / 'Payload' / 'Demo.app'
    ws.mkdir(parents=True, exist_ok=True)
    (ws / 'Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': 'com.demo'}))
    cid = _static_candidate(aid, klass='ATS_ARBITRARY_LOADS')
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        # the model guesses a path= kwarg; the server owns the paths, so the tool still runs
        _rt('run_tool', tool_name='plist_parse', typed_arguments={'path': '/etc/hosts'}),
        _rt('finish_phase')])))
    ev = c.get(f'/api/assessments/{aid}/evidence').json()['data']
    assert any(e['kind'] == 'tool-plist_parse' for e in ev), 'static analyzer ran and produced evidence'


def test_failed_tool_attempt_is_charged_fed_back_and_halts_spinning_loop():
    # Fix #2: a failing tool call is charged to the budget AND recorded as an observation the next
    # turn can see, so the loop stops spinning. The previously-dead no_progress_turns guard now
    # terminates the run instead of burning every scripted turn.
    import json
    from backend.app.db import ASSESS  # noqa: F401 (keep import parity)
    _register_boom()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    _static_candidate(aid, klass='INSECURE_LOCAL_STORAGE')
    rt = StubRuntime([_rt('run_tool', tool_name='boom_probe', typed_arguments={'path': '/x'})] * 20)
    asyncio.run(agent_loop_core(aid, rid, rt))
    # the loop halted on the no-progress budget BEFORE exhausting the 20-step script
    assert rt.usage.no_progress_turns >= rt.budget.max_no_progress_turns
    assert len(rt.script) > 0, 'loop halted early instead of spinning through every turn'
    # failures were charged (not silently ignored as before)
    assert rt.usage.tool_failures >= 1 and rt.usage.tool_attempts >= 1
    # and the failure was fed back as an observation the model would see next turn
    with conn() as cx:
        sj = cx.execute('SELECT state_json FROM graph_states WHERE run_id=?', (rid,)).fetchone()['state_json']
    obs = json.loads(sj).get('recent_observations') or []
    assert any(o.get('status') == 'error' for o in obs), 'failed tool recorded as an error observation'
    # no evidence from the failing tool
    ev = c.get(f'/api/assessments/{aid}/evidence').json()['data']
    assert not any(e['kind'] == 'tool-boom_probe' for e in ev)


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


def test_unresolved_static_candidate_stays_unconfirmed_no_checkpoint():
    # The evidence-upload backlog is gone: a lead the agent could not prove is NOT turned into a
    # "capture this" checkpoint for a human. It stays an unconfirmed candidate and the run completes.
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    cid = _static_candidate(aid, klass='INSECURE_LOCAL_STORAGE')
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([_rt('finish_phase')])))
    # NO checkpoint raised for the unresolved lead
    cps = [x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data'] if x['hypothesis_id'] == cid]
    assert cps == []
    # the lead stays an unconfirmed candidate (needs investigation)
    cand = c.get(f'/api/assessments/{aid}/candidates').json()['data']
    assert any(x['id'] == cid for x in cand['unconfirmed'])
    # and the run COMPLETED rather than pausing for a human
    assert c.get(f'/api/assessments/{aid}/runs').json()['data'][0]['status'] == 'complete'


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


def test_halt_path_completes_no_checkpoint_backlog():
    # A loop that HALTS (model returns a non-decision) finalizes WITHOUT sweeping open leads into a
    # human-capture backlog. Unresolved leads stay unconfirmed and the run completes.
    _register_dummy()
    aid, rid = _static_only_assessment()
    c.put(f'/api/assessments/{aid}/scope', json={'targets': []})
    cid = _static_candidate(aid, klass='OVERBROAD_ENTITLEMENT')
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([])))   # empty script -> no_progress -> halt
    cps = [x for x in c.get(f'/api/assessments/{aid}/checkpoints').json()['data'] if x['hypothesis_id'] == cid]
    assert cps == []
    assert any(x['id'] == cid for x in c.get(f'/api/assessments/{aid}/candidates').json()['data']['unconfirmed'])
    assert c.get(f'/api/assessments/{aid}/runs').json()['data'][0]['status'] == 'complete'
