import os, tempfile, asyncio, json
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
from fastapi.testclient import TestClient
from backend.app.main import (app, agent_loop_core, assemble_candidate_context,
                              _digest_result, conn, uid, now)
from backend.app.graph_runtime import GraphState
from backend.app.budgets import Usage, Budget
from backend.app.tool_registry import register, ToolDefinition
from backend.app.engine import ToolResult

c = TestClient(app)

_LONG_SECRET = 'abcdef1234567890SECRETXYZ'   # under a known secret key-name -> must be redacted


def _register_chain_probe():
    def chain_probe(**kw):
        return ToolResult(status='ok', facts={'marker': 'CHAINPROOF',
                          'matched_files': ['Documents/session.sqlite'],
                          'access_token': _LONG_SECRET})
    register(ToolDefinition('chain_probe', '1.0', 'offline chain test probe', network=False,
                            scope_required=False, side_effect_class='read_only'), chain_probe)


class RecordingRuntime:
    """StubRuntime that also keeps every context it was asked to decide on."""
    def __init__(self, script):
        self.script = list(script); self.usage = Usage(); self.budget = Budget(); self.contexts = []
    async def next(self, context):
        self.contexts.append(context)
        if self.script:
            return {'status': 'decision', 'decision': self.script.pop(0)}
        return {'status': 'no_progress', 'reason': 'script exhausted'}


def _rt(action, **kw):
    d = {'objective': kw.pop('objective', 'o'), 'evidence_interpretation': kw.pop('ei', 'e'),
         'action': action, 'side_effect_class': 'read_only', 'concise_reason': kw.pop('cr', action)}
    d.update(kw); return d


def _assessment_with_active_target():
    aid = c.post('/api/assessments', json={'name': 'Chain', 'environment': 'uat',
                 'model_name': 'qwen3-14b:40k', 'transport': {'mode': 'direct'}}).json()['data']['id']
    tid, rid = uid('TGT'), uid('RUN')
    with conn() as cx:
        cx.execute("INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source,decision) "
                   "VALUES(?,?,?,?,?,?,?, 'active')",
                   (tid, aid, 'https://uat.example.test/api', 'uat.example.test', '/api', 'http', 'test'))
        cx.execute("UPDATE assessments SET capability_profile='internal_disposable_uat' WHERE id=?", (aid,))
        cx.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                   (rid, aid, 'running', 'PENTEST_LOOP', 'test', now(), now()))
    return aid, tid, rid


def test_digest_result_extracts_facts_and_redacts_secrets():
    dig = _digest_result('ios_storage_inventory',
                         {'status': 'ok',
                          'facts': {'matched_files': [{'rel': 'Documents/db', 'matched_patterns': ['token']}],
                                    'access_token': _LONG_SECRET},
                          'limitations': ['partial read']})
    assert dig['tool'] == 'ios_storage_inventory' and dig['status'] == 'ok'
    assert 'matched_files' in dig['key_facts']                 # real observation is carried to the model
    assert _LONG_SECRET not in dig['key_facts']                # secret under a known key-name is redacted out
    assert '[REDACTED]' in dig['key_facts']
    assert dig['limitations'] == ['partial read']


def test_digest_result_handles_non_toolresult_dict():
    dig = _digest_result('x', {'added': ['a'], 'removed': []})   # no 'facts' key -> digest the dict itself
    assert 'added' in dig['key_facts'] and dig['status'] == 'ok'


def test_next_turn_sees_prior_tool_output_and_chain():
    """The keystone: after a tool runs, the NEXT model turn's context must carry recent_observations
    (what the tool actually found) and chain_so_far — otherwise the agent cannot chain step N+1 off N."""
    _register_chain_probe()
    aid, tid, rid = _assessment_with_active_target()
    rt = RecordingRuntime([
        _rt('run_tool', tool_name='chain_probe', typed_arguments={}, objective='enumerate storage'),
        _rt('finish_phase'),
    ])
    asyncio.run(agent_loop_core(aid, rid, rt))

    # contexts[0] was built before any tool ran; contexts[1] is the turn AFTER chain_probe.
    assert len(rt.contexts) >= 2, 'expected a second decision turn after the tool ran'
    before, after = rt.contexts[0], rt.contexts[1]
    assert not before.get('recent_observations'), 'no observations before the first tool runs'

    obs = after.get('recent_observations') or []
    assert obs and obs[-1]['tool'] == 'chain_probe'
    assert 'CHAINPROOF' in obs[-1]['key_facts'], 'the next turn must see what the tool returned'
    assert _LONG_SECRET not in json.dumps(obs), 'secrets stay redacted in the fed-back observation'

    chain = after.get('chain_so_far') or []
    assert any(s.get('kind') == 'tool' and s.get('tool') == 'chain_probe' for s in chain)


def test_candidate_context_surfaces_observations_and_chain():
    aid = c.post('/api/assessments', json={'name': 'CandCtx', 'environment': 'uat',
                 'model_name': 'qwen3-14b:40k', 'transport': {'mode': 'direct'}}).json()['data']['id']
    cand = {'id': 'HYP-cc', 'class': 'INSECURE_LOCAL_STORAGE', 'claim': 'token stored in plaintext',
            'severity': 'medium', 'url': None,
            'facts': json.dumps({'required_evidence': 'runtime dump of the stored token',
                                 'observation': 'plist write of auth_token'})}
    st = GraphState(assessment_id=aid, run_id='RUN-cc')
    st.recent_observations = [{'tool': 'ios_storage_inventory', 'status': 'ok',
                               'key_facts': '{"matched_files":["Documents/session.sqlite"]}', 'limitations': []}]
    st.chain = [{'step': 1, 'kind': 'tool', 'tool': 'ios_storage_inventory', 'why': 'enumerate',
                 'status': 'ok', 'key_facts': '...'}]
    with conn() as cx:
        ctx = assemble_candidate_context(cx, {'id': aid, 'environment': 'uat'}, cand, st, Usage(),
                                         'authorized_device_runtime')
    assert ctx['recent_observations'] and ctx['recent_observations'][0]['tool'] == 'ios_storage_inventory'
    assert ctx['chain_so_far'] and ctx['chain_so_far'][0]['kind'] == 'tool'


def test_chain_resets_between_work_items_but_observations_persist():
    """chain_so_far is scoped to the current objective (reset per work item); recent_observations is a
    rolling cross-objective memory so a capture done for one lead can inform the next."""
    _register_chain_probe()
    aid, tid, rid = _assessment_with_active_target()
    # add a second active target so the loop works two items back to back
    with conn() as cx:
        cx.execute("INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source,decision) "
                   "VALUES(?,?,?,?,?,?,?, 'active')",
                   (uid('TGT'), aid, 'https://uat.example.test/v2', 'uat.example.test', '/v2', 'http', 'test'))
    rt = RecordingRuntime([
        _rt('run_tool', tool_name='chain_probe', typed_arguments={}),  # target 1
        _rt('finish_phase'),
        _rt('run_tool', tool_name='chain_probe', typed_arguments={}),  # target 2
        _rt('finish_phase'),
    ])
    asyncio.run(agent_loop_core(aid, rid, rt))
    # the first turn of target 2 (4th recorded context) should have an empty chain but carry the
    # observation from target 1.
    t2_first = rt.contexts[2]
    assert (t2_first.get('chain_so_far') or []) == [], 'chain resets at a new work item'
    assert t2_first.get('recent_observations'), 'observations persist across work items'
