import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_pf_test')
from fastapi.testclient import TestClient
from backend.app.main import app, conn, VAULT
from backend.app import preflight as pf
from backend.app import main as mainmod

c = TestClient(app)

FULL = dict(writable=True, free_gb=50.0, data_dir='/d', model='qwen3-14b:40k',
            ollama_models=['qwen3-14b:40k'], model_smoke=True, frida_host='16.1.0',
            device_registered=True, ssh_ok=True, device_who='root@dev', frida_device='16.1.0',
            jb_kind='rootless', jb_prefix='/var/jb', app_present=True, app_listable=True, bundle='com.x',
            mitm_installed=True, mitm_port=8080, mitm_port_free=True, burp_reachable=True, usb_ids=['abcd'])


def _level(**over):
    p = dict(FULL); p.update(over)
    return pf.build_checks(p)


def test_full_when_everything_ready():
    assert _level()['level'] == 'FULL'


def test_blocked_when_ollama_or_model_missing():
    assert _level(ollama_models=None)['level'] == 'BLOCKED'       # ollama down
    assert _level(ollama_models=['other:1b'])['level'] == 'BLOCKED'  # model not pulled


def test_partial_when_no_device():
    r = _level(device_registered=False, ssh_ok=False)
    assert r['level'] == 'PARTIAL'
    ssh = [x for x in r['checks'] if x['key'] == 'device_ssh'][0]
    assert ssh['status'] == 'blocked' and 'register' in ssh['fix'].lower()


def test_partial_on_frida_version_mismatch_with_clear_message():
    r = _level(frida_device='15.0.0')
    assert r['level'] == 'PARTIAL'
    fd = [x for x in r['checks'] if x['key'] == 'frida_device'][0]
    assert fd['status'] == 'blocked' and '16.1.0' in fd['fix'] and '15.0.0' in fd['detail']


def test_rootless_jailbreak_detected():
    jb = pf.c_jailbreak('rootless', '/var/jb')
    assert jb.status == 'ok' and '/var/jb' in jb.detail


def test_burp_unreachable_is_warning_not_block():
    assert pf.c_burp(False, 'http://127.0.0.1:9876').status == 'warning'
    assert pf.c_mitm(True, 8080, False).status == 'warning'       # port busy -> warn, not block
    assert pf.c_mitm(False, 8080, True).status == 'blocked'       # not installed -> block


def test_model_smoke_parse_failure_is_warning():
    assert pf.c_model_smoke(False, 'no json').status == 'warning'
    assert pf.c_model_smoke(True).status == 'ok'


def test_device_registration_vaults_password_and_never_returns_it():
    aid = c.post('/api/assessments', json={'name': 'Dev', 'environment': 'uat'}).json()['data']['id']
    body = {'host': '10.0.0.5', 'ssh_user': 'root', 'password': 'sup3r-secret', 'bundle_id': 'com.x'}
    r = c.post(f'/api/assessments/{aid}/device', json=body)
    assert r.status_code == 200
    assert 'sup3r-secret' not in r.text and 'password' not in r.json()['data']
    with conn() as cx:
        row = cx.execute('SELECT secret_handle FROM devices WHERE assessment_id=?', (aid,)).fetchone()
    assert row['secret_handle'].startswith('SECRET-') and VAULT.get(row['secret_handle']) == 'sup3r-secret'


def test_preflight_endpoint_uses_gathered_primitives(monkeypatch):
    aid = c.post('/api/assessments', json={'name': 'PF', 'environment': 'uat'}).json()['data']['id']
    monkeypatch.setattr(mainmod, 'gather_preflight', lambda _aid: dict(FULL, device_registered=False, ssh_ok=False))
    r = c.get(f'/api/assessments/{aid}/preflight')
    assert r.status_code == 200
    d = r.json()['data']
    assert d['level'] == 'PARTIAL' and any(x['key'] == 'frida_host' for x in d['checks'])
