import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_pf_test')
from fastapi.testclient import TestClient
from backend.app.main import app, conn, VAULT
from backend.app import preflight as pf
from backend.app import main as mainmod
from backend.app.engine import ToolResult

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


# ---------- mode-aware level ----------

def test_on_device_mode_is_full_without_a_traffic_engine():
    # On-Device never needs live traffic capture, so missing mitm/burp must not drop it below FULL.
    r = pf.build_checks(dict(FULL, mitm_installed=False, burp_reachable=False), 'on_device')
    assert r['level'] == 'FULL'


def test_full_live_still_requires_a_traffic_engine():
    r = pf.build_checks(dict(FULL, mitm_installed=False, burp_reachable=False), 'full_live')
    assert r['level'] == 'PARTIAL'


def test_default_mode_keeps_traffic_required():
    # empty mode keeps the strict behaviour (nothing silently relaxed)
    assert pf.build_checks(dict(FULL, mitm_installed=False, burp_reachable=False))['level'] == 'PARTIAL'


# ---------- auto-heal planning (pure) ----------

def test_plan_heal_starts_frida_when_device_up_but_server_down():
    acts = pf.plan_heal(dict(FULL, frida_device=None))
    assert [a.key for a in acts] == ['start_frida_server']


def test_plan_heal_empty_when_frida_already_running():
    assert pf.plan_heal(FULL) == []


def test_plan_heal_empty_without_a_reachable_device():
    assert pf.plan_heal(dict(FULL, device_registered=False, ssh_ok=False, frida_device=None)) == []
    assert pf.plan_heal(dict(FULL, ssh_ok=False, frida_device=None)) == []


# ---------- heal endpoint ----------

def test_heal_endpoint_no_device_reports_nothing_and_re_levels(monkeypatch):
    aid = c.post('/api/assessments', json={'name': 'Heal', 'environment': 'uat'}).json()['data']['id']
    monkeypatch.setattr(mainmod, 'gather_preflight',
                        lambda _a: dict(FULL, device_registered=False, ssh_ok=False, frida_device=None))
    r = c.post(f'/api/assessments/{aid}/preflight/heal')
    assert r.status_code == 200
    d = r.json()['data']
    assert d['actions'] == [] and d['before_level'] == 'PARTIAL' and d['after_level'] == 'PARTIAL'
    assert 'identity' in d['checks']


def test_heal_endpoint_runs_planned_action(monkeypatch):
    aid = c.post('/api/assessments', json={'name': 'Heal2', 'environment': 'uat', 'mode': 'on_device'}).json()['data']['id']
    # register a device so the heal has credentials to use
    c.post(f'/api/assessments/{aid}/device', json={'host': '10.0.0.9', 'ssh_user': 'mobile', 'password': 'pw', 'bundle_id': 'com.x'})
    calls = {'n': 0}
    def fake_gather(_a):
        # first gather: frida down; after the (stubbed) heal runs, report it up
        p = dict(FULL, frida_device=(None if calls['n'] == 0 else '16.1.0'), jb_prefix='/var/jb')
        calls['n'] += 1
        return p
    monkeypatch.setattr(mainmod, 'gather_preflight', fake_gather)
    monkeypatch.setitem(mainmod._HEAL_EXEC, 'start_frida_server', lambda *a: (True, 'frida-server is running'))
    r = c.post(f'/api/assessments/{aid}/preflight/heal')
    assert r.status_code == 200
    d = r.json()['data']
    assert [a['key'] for a in d['actions']] == ['start_frida_server']
    assert d['actions'][0]['ok'] is True
    assert d['before_level'] == 'PARTIAL' and d['after_level'] == 'FULL'


# ---------- installed-app picker ----------

def test_device_apps_lists_and_sorts_by_name(monkeypatch):
    aid = c.post('/api/assessments', json={'name': 'Apps', 'environment': 'uat'}).json()['data']['id']
    monkeypatch.setattr(mainmod, 'frida_enumerate_apps', lambda engine: ToolResult(
        facts={'app_count': 2, 'apps': [{'identifier': 'com.z', 'name': 'Zeta', 'pid': 0},
                                        {'identifier': 'com.a', 'name': 'Alpha', 'pid': 123}]}))
    r = c.get(f'/api/assessments/{aid}/device/apps')
    assert r.status_code == 200
    d = r.json()['data']
    assert d['count'] == 2 and d['error'] == ''
    assert [a['name'] for a in d['apps']] == ['Alpha', 'Zeta']   # sorted by name, case-insensitive


def test_device_apps_blocked_returns_friendly_error_not_500(monkeypatch):
    aid = c.post('/api/assessments', json={'name': 'Apps2', 'environment': 'uat'}).json()['data']['id']
    monkeypatch.setattr(mainmod, 'frida_enumerate_apps', lambda engine: ToolResult(
        status='blocked', limitations=['no frida device (usb): timed out']))
    r = c.get(f'/api/assessments/{aid}/device/apps')
    assert r.status_code == 200
    d = r.json()['data']
    assert d['apps'] == [] and d['count'] == 0 and 'frida' in d['error'].lower()


def test_device_apps_404_for_unknown_assessment():
    assert c.get('/api/assessments/ASM-nope/device/apps').status_code == 404


def test_set_device_bundle_updates_registered_device():
    aid = c.post('/api/assessments', json={'name': 'Bnd', 'environment': 'uat'}).json()['data']['id']
    c.post(f'/api/assessments/{aid}/device', json={'host': '10.0.0.2', 'ssh_user': 'mobile', 'password': 'pw', 'bundle_id': 'com.old'})
    r = c.put(f'/api/assessments/{aid}/device/bundle', json={'bundle_id': 'com.new'})
    assert r.status_code == 200 and r.json()['data']['bundle_id'] == 'com.new'
    assert c.get(f'/api/assessments/{aid}/device').json()['data']['bundle_id'] == 'com.new'


def test_set_device_bundle_404_without_registered_device():
    aid = c.post('/api/assessments', json={'name': 'Bnd2', 'environment': 'uat'}).json()['data']['id']
    assert c.put(f'/api/assessments/{aid}/device/bundle', json={'bundle_id': 'com.x'}).status_code == 404
