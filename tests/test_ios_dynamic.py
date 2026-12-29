from backend.app import main  # noqa: F401  (importing registers the device tools in the catalog)
from backend.app.frida_engine import DeviceSession, FridaUnavailable
from backend.app import ios_dynamic as dyn
from backend.app import capabilities as caps


class StubEngine:
    def __init__(self, apps=None, msgs=None, fail=None):
        self._apps = apps or [{'identifier': 'com.x.app', 'name': 'X', 'pid': 0}]
        self._msgs = msgs or []
        self._fail = fail

    def enumerate_apps(self):
        if self._fail: raise FridaUnavailable(self._fail)
        return self._apps

    def run_script(self, target, js, spawn=False, dwell=1.5):
        if self._fail: raise FridaUnavailable(self._fail)
        return list(self._msgs)


def test_enumerate_ok_and_blocked():
    assert dyn.frida_enumerate_apps(StubEngine()).facts['app_count'] == 1
    r = dyn.frida_enumerate_apps(StubEngine(fail='no frida device (usb)'))
    assert r.status == 'blocked' and 'no frida device' in r.limitations[0]


def test_run_script_collects_sends_and_errors():
    eng = StubEngine(msgs=[{'type': 'send', 'payload': {'note': 'hi'}}, {'type': 'error', 'description': 'boom'}])
    r = dyn.frida_run_script(eng, 'com.x.app', 'x')
    assert r.facts['messages'] == [{'note': 'hi'}] and r.status == 'error' and r.facts['count'] == 2


def test_recipe_known_unknown_and_spawn_default():
    eng = StubEngine(msgs=[{'type': 'send', 'payload': {'tool': 'keychain_dump', 'note': 'hook installed'}}])
    ok = dyn.frida_recipe(eng, 'com.x.app', 'keychain_dump')
    assert ok.status == 'ok' and ok.facts['tool'] == 'keychain_dump'
    bad = dyn.frida_recipe(eng, 'com.x.app', 'nonsense')
    assert bad.status == 'error' and 'unknown recipe' in bad.limitations[0]
    assert set(['ssl_unpin', 'jb_bypass', 'keychain_dump', 'nsuserdefaults_dump']) <= set(dyn.SCRIPTS)


def test_objection_fallback_absent_and_present(monkeypatch):
    monkeypatch.setattr(dyn, 'objection_available', lambda which=None: False)
    assert dyn.objection_run(['x']).status == 'blocked'       # absent -> blocked, never invoked
    monkeypatch.setattr(dyn, 'objection_available', lambda which=None: True)
    class P: returncode = 0; stdout = 'ok'; stderr = ''
    r = dyn.objection_run(['explore'], runner=lambda a: P())  # injected runner, no real objection
    assert r.status == 'ok' and r.facts['returncode'] == 0


def test_device_tools_gated_to_device_profile():
    # frida tools must NOT be offered under the default UAT profile...
    uat = {t['name'] for t in caps.tools_for('artifact', 'internal_disposable_uat')}
    assert 'frida_recipe' not in uat and 'ios_locate_containers' not in uat
    # ...but ARE under the authorized device-runtime profile
    dev = {t['name'] for t in caps.tools_for('artifact', 'authorized_device_runtime')}
    assert {'frida_enumerate_apps', 'frida_run_script', 'frida_recipe'} <= dev


def test_device_session_defaults():
    s = DeviceSession(host='10.0.0.5')
    assert s.user == 'mobile' and s.transport == 'usb' and s.jb_prefix == ''
