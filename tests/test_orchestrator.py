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
    with main.conn() as c:
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                  (main.uid('RUN'), aid, 'paused', 'PASSIVE_RECON', 'x', main.now(), main.now()))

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
