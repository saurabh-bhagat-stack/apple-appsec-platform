import os, tempfile
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
from fastapi.testclient import TestClient
from backend.app import main

client = TestClient(main.app)


def _mk():
    return client.post('/api/assessments', json={'name': 'orch', 'environment': 'uat'}).json()['data']['id']

def _artifact(aid):
    with main.conn() as c:
        c.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)',
                  (main.uid('ART'), aid, 'ios', '/tmp/x.bin', 'sha', 1, 'ios', main.now()))

def _passive_run(aid):
    # Simulate what passive_worker actually leaves behind: a run plus the url-scan
    # evidence row that _static_done keys on.
    with main.conn() as c:
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                  (main.uid('RUN'), aid, 'paused', 'WAIT_SCOPE', 'x', main.now(), main.now()))
        c.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?)',
                  (main.uid('EV'), aid, 'artifact-url-scan', 'sim', '/tmp/x', 'sha', main.now()))

def _candidate(aid):
    with main.conn() as c:
        c.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) '
                  'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                  (main.uid('HYP'), aid, 'info-leak', 'c', 'discovered', 'r', main.now(), main.now(), '{}', '[]', None, 'low', 'c'))

def _scope(aid):
    with main.conn() as c:
        c.execute('UPDATE assessments SET scope_version=1 WHERE id=?', (aid,))

def _run_full(aid):
    return client.post(f'/api/assessments/{aid}/run-full').json()['data']

def _no_spawn(monkeypatch):
    # stop the background orchestrator from actually running in the 'started' cases
    def fake(coro, *a, **k):
        try: coro.close()
        except Exception: pass
        return None
    monkeypatch.setattr(main.asyncio, 'create_task', fake)


def test_needs_artifact():
    aid = _mk()
    assert _run_full(aid)['status'] == 'needs_artifact'

def test_started_when_no_static(monkeypatch):
    _no_spawn(monkeypatch)
    aid = _mk(); _artifact(aid)
    assert _run_full(aid)['status'] == 'started'

def test_needs_scope_after_static_with_candidate():
    aid = _mk(); _artifact(aid); _passive_run(aid); _candidate(aid)   # static done, not scoped
    assert _run_full(aid)['status'] == 'needs_scope'

def test_no_leads_after_static_scoped_but_empty():
    aid = _mk(); _artifact(aid); _passive_run(aid); _scope(aid)       # static done, scoped, no candidate/target
    assert _run_full(aid)['status'] == 'no_leads'

def test_started_when_authorized(monkeypatch):
    _no_spawn(monkeypatch)
    aid = _mk(); _artifact(aid); _passive_run(aid); _candidate(aid); _scope(aid)  # authorized -> agent
    assert _run_full(aid)['status'] == 'started'

def test_running_guard():
    aid = _mk(); _artifact(aid)
    with main.conn() as c:
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                  (main.uid('RUN'), aid, 'running', 'PENTEST_LOOP', 'x', main.now(), main.now()))
    assert _run_full(aid)['status'] == 'running'


def test_preauthorize_sets_scope_up_front():
    aid = client.post('/api/assessments', json={
        'name': 'pre', 'environment': 'uat',
        'capability_profile': 'authorized_external_mcp',
        'preauthorize': True, 'scope_hosts': ['api.acme.com']}).json()['data']['id']
    a = client.get(f'/api/assessments/{aid}').json()['data']
    assert a['capability_profile'] == 'authorized_external_mcp'
    assert a['status'] == 'ready' and a['scope_version'] == 1

def test_preauthorized_runs_without_scope_stop(monkeypatch):
    _no_spawn(monkeypatch)
    aid = client.post('/api/assessments', json={
        'name': 'pre2', 'environment': 'uat',
        'capability_profile': 'authorized_full_runtime', 'preauthorize': True}).json()['data']['id']
    _artifact(aid); _passive_run(aid); _candidate(aid)          # static done, pre-authorized at creation
    assert _run_full(aid)['status'] == 'started'                 # NOT needs_scope

def test_not_preauthorized_still_gates():
    aid = client.post('/api/assessments', json={'name': 'nopre', 'environment': 'uat'}).json()['data']['id']
    _artifact(aid); _passive_run(aid); _candidate(aid)          # static done, NOT pre-authorized
    assert _run_full(aid)['status'] == 'needs_scope'             # gate preserved for the non-preauthorized path

def test_auto_scope_applies_host_allowlist():
    aid = client.post('/api/assessments', json={
        'name': 'as', 'environment': 'uat', 'preauthorize': True,
        'scope_hosts': ['api.acme.com']}).json()['data']['id']
    with main.conn() as c:
        for host in ('api.acme.com', 'www.acme.com', 'evil.test'):
            c.execute('INSERT INTO targets(id,assessment_id,url,host,base_path,kind,source) VALUES(?,?,?,?,?,?,?)',
                      (main.uid('TGT'), aid, f'https://{host}/x', host, '/x', 'http', 'a'))
    main._auto_scope(aid)
    with main.conn() as c:
        dec = {r['host']: r['decision'] for r in c.execute('SELECT host,decision FROM targets WHERE assessment_id=?', (aid,))}
    assert dec['api.acme.com'] == 'active' and dec['www.acme.com'] == 'excluded' and dec['evil.test'] == 'excluded'


def test_authorized_static_done_does_not_reask_scope(monkeypatch):
    # Regression: an already-authorized assessment with static done + a candidate must
    # proceed to the agent, not re-raise the scope gate (the "asked scope again" bug).
    _no_spawn(monkeypatch)
    aid = _mk(); _artifact(aid); _passive_run(aid); _candidate(aid); _scope(aid)
    assert _run_full(aid)['status'] == 'started'

def test_static_done_survives_phase_change(monkeypatch):
    # _static_done must stay true once the url-scan evidence exists, even though the run's
    # phase has moved to WAIT_SCOPE — otherwise discovery (and the scope prompt) re-runs.
    aid = _mk(); _artifact(aid); _passive_run(aid)
    assert main._static_done(aid) is True
