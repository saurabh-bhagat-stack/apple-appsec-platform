import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_bypass_test')
from fastapi.testclient import TestClient
from backend.app.main import app, conn
from backend.app import bypass as bp

c = TestClient(app)


# ---------- pure: mode fall-through ----------

def test_drop_mode_falls_to_the_mode_below_never_up():
    assert bp.drop_mode('full_live', 'on_device') == 'on_device'
    assert bp.drop_mode('full_live', 'static') == 'static'
    assert bp.drop_mode('on_device', 'static') == 'static'
    assert bp.drop_mode('static', 'static') == 'static'
    # a drop can never raise the mode
    assert bp.drop_mode('static', 'full_live') == 'static'
    assert bp.drop_mode('on_device', 'full_live') == 'on_device'


# ---------- pure: recipe outcome ----------

def test_outcome_ok_only_on_confirmed_success():
    assert bp.outcome({'status': 'ok', 'facts': {'messages': [{'note': 'custom_verify neutralised'}]}}) == 'ok'


def test_outcome_failed_on_error_send_or_no_confirmation():
    assert bp.outcome({'status': 'ok', 'facts': {'messages': [{'error': 'pinning export not found'}]}}) == 'failed'
    assert bp.outcome({'status': 'ok', 'facts': {'messages': []}}) == 'failed'      # unconfirmed -> never assume success
    assert bp.outcome({'status': 'error', 'facts': {}}) == 'failed'
    assert bp.outcome(None) == 'failed'


def test_outcome_blocked_when_frida_unavailable():
    assert bp.outcome({'status': 'blocked', 'limitations': ['no frida device']}) == 'blocked'


# ---------- pure: classify ----------

def test_classify_maps_failed_recipe_to_bypass_kind():
    fail = {'status': 'ok', 'facts': {'messages': [{'error': 'not found'}]}}
    assert bp.classify('frida_recipe', {'recipe': 'ssl_unpin'}, fail) == 'ssl_pinning'
    assert bp.classify('frida_recipe', {'recipe': 'jb_bypass'}, fail) == 'jailbreak_detection'


def test_classify_none_on_success_or_other_tools():
    ok = {'status': 'ok', 'facts': {'messages': [{'note': 'ok'}]}}
    assert bp.classify('frida_recipe', {'recipe': 'ssl_unpin'}, ok) is None
    assert bp.classify('frida_recipe', {'recipe': 'keychain_dump'}, {'status': 'ok'}) is None
    assert bp.classify('ios_storage_inventory', {}, {'status': 'ok'}) is None


# ---------- endpoint: apply fall-through ----------

def _mk(mode):
    return c.post('/api/assessments', json={'name': 'Byp', 'environment': 'uat', 'mode': mode}).json()['data']['id']


def test_ssl_pinning_drops_full_live_to_on_device_with_finding_and_coverage():
    aid = _mk('full_live')
    r = c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'ssl_pinning'})
    assert r.status_code == 200
    d = r.json()['data']
    assert d['from_mode'] == 'full_live' and d['effective_mode'] == 'on_device' and d['dropped'] is True
    assert d['finding_created'] is True and d['control'] == 'MASVS-NETWORK'
    # effective mode persisted
    assert c.get(f'/api/assessments/{aid}').json()['data']['effective_mode'] == 'on_device'
    # finding recorded (informational — a working defense is not a vuln)
    finds = c.get(f'/api/assessments/{aid}/findings').json()['data']
    f = [x for x in finds if x['id'] == d['finding_id']][0]
    assert f['severity'] == 'informational' and 'pinning' in f['title'].lower()
    # coverage gap on the mapped control
    cov = {x['control']: x for x in c.get(f'/api/assessments/{aid}/coverage').json()['data']}
    assert cov['MASVS-NETWORK']['status'] == 'limited' and 'pinning' in cov['MASVS-NETWORK']['limitations'].lower()


def test_bypass_failure_is_idempotent_per_kind():
    aid = _mk('full_live')
    first = c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'ssl_pinning'}).json()['data']
    second = c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'ssl_pinning'}).json()['data']
    assert first['finding_created'] is True and second['finding_created'] is False
    # already at on_device, so the second call does not drop further
    assert second['effective_mode'] == 'on_device' and second['dropped'] is False
    finds = c.get(f'/api/assessments/{aid}/findings').json()['data']
    assert len([x for x in finds if x['id'] == first['finding_id']]) == 1


def test_jailbreak_detection_and_frida_attach_drop_device_modes_to_static():
    aid = _mk('on_device')
    jb = c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'jailbreak_detection'}).json()['data']
    assert jb['effective_mode'] == 'static' and jb['dropped'] is True
    aid2 = _mk('on_device')
    fa = c.post(f'/api/assessments/{aid2}/bypass-failure', json={'bypass': 'frida_attach'}).json()['data']
    assert fa['effective_mode'] == 'static' and fa['control'] == 'MASVS-RESILIENCE'


def test_bypass_failure_404_for_unknown_assessment():
    assert c.post('/api/assessments/ASM-nope/bypass-failure', json={'bypass': 'ssl_pinning'}).status_code == 404


def test_bypass_failure_rejects_unknown_kind():
    aid = _mk('full_live')
    assert c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'nonsense'}).status_code == 422
