import os, tempfile, base64
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
import pytest
from backend.app import main, device, tool_schemas, capabilities
from backend.app.frida_engine import DeviceSession, RealFridaEngine
from backend.app.tool_executor import ExecutionError

# ---- a fake on-device SSH exec, so the capture tools are testable with no device ----
_CONT = '/private/var/mobile/Containers/Data/Application/AAAA-1111'
_FILES = {
    _CONT + '/Library/Preferences/com.doitbest.app.plist':
        '<plist><dict><key>session_token</key><string>abc1234567890SECRETXYZ</string></dict></plist>',
    _CONT + '/Documents/profile.json':
        '{"email":"victim@example.com","auth":"Bearer longlivedtokenvalue1234567890"}',  # hygiene:allow (synthetic fixture token)
    _CONT + '/Library/Caches/thumb.bin': 'nothing-interesting-here',
}

def _stub_exec(host, user, command, password=None, port=22, timeout=60):
    if 'mobile_container_manager' in command:
        return _CONT + '\n', '', 0
    if command.startswith('find ') and '-type f' in command and 'base64' not in command:
        return '\n'.join(_FILES) + '\n', '', 0
    if 'stat -f' in command:
        return '64|-rw-------|mobile\n', '', 0
    if 'base64' in command:
        import shlex
        path = next((t for t in shlex.split(command) if t in _FILES), None)
        return base64.b64encode(_FILES.get(path, '').encode()).decode() + '\n', '', 0
    return '', '', 0


def test_storage_inventory_finds_and_redacts(tmp_path):
    out = tmp_path / 'inv.json'
    r = device.storage_inventory('h', 'mobile', 'com.doitbest.app', out, password='pw', _exec=_stub_exec)
    assert r.status == 'ok'
    rels = {m['rel']: m for m in r.facts['matched_files']}
    assert 'Library/Preferences/com.doitbest.app.plist' in rels
    assert 'Documents/profile.json' in rels
    assert 'Library/Caches/thumb.bin' not in rels           # no sensitive pattern -> not flagged
    assert 'token' in rels['Library/Preferences/com.doitbest.app.plist']['matched_patterns']
    # the raw secret value is redacted everywhere in the written evidence
    blob = out.read_text()
    assert 'abc1234567890SECRETXYZ' not in blob
    assert 'longlivedtokenvalue1234567890' not in blob
    assert '<REDACTED>' in blob


def test_read_storage_item_targeted(tmp_path):
    out = tmp_path / 'item.json'
    r = device.read_storage_item('h', 'mobile', 'com.doitbest.app',
                                 'Documents/profile.json', out, password='pw', _exec=_stub_exec)
    assert r.status == 'ok' and r.facts['readable'] is True
    assert set(r.facts['matched_patterns']) & {'email', 'auth', 'bearer'}
    assert 'longlivedtokenvalue1234567890' not in out.read_text()


def test_missing_container_blocks(tmp_path):
    r = device.storage_inventory('h', 'mobile', 'com.absent.app', tmp_path / 'x.json',
                                 password='pw', _exec=lambda *a, **k: ('', '', 0))
    assert r.status == 'blocked'


# ---- schema: server-owned params hidden from the model; model args validated ----

def test_device_schema_hides_server_params():
    spec = tool_schemas.model_arg_spec('ios_storage_inventory')
    assert set(spec) <= {'patterns'}                        # host/user/password/bundle_id/out are NOT model args
    assert tool_schemas.model_arg_spec('ios_read_storage_item')['rel_path']['required'] is True
    assert tool_schemas.is_device_tool('frida_recipe')

def test_device_model_args_require_rel_path():
    with pytest.raises(tool_schemas.ToolArgError):
        tool_schemas.build_device_model_args('ios_read_storage_item', {})
    assert tool_schemas.build_device_model_args('frida_recipe', {'recipe': 'keychain_dump'}) == {'recipe': 'keychain_dump'}
    with pytest.raises(tool_schemas.ToolArgError):
        tool_schemas.build_device_model_args('frida_recipe', {'recipe': 'not_a_recipe'})


# ---- injection: build_device_args injects the server-owned device session ----

def test_build_device_args_injects_session(monkeypatch, tmp_path):
    sess = DeviceSession(host='10.0.0.5', user='mobile', password='sekret', bundle_id='com.doitbest.app')
    monkeypatch.setattr(main, '_device_session', lambda aid: sess)
    args = main._build_device_args('ios_storage_inventory', {'patterns': ['pin']}, 'ASM-x')
    assert args['host'] == '10.0.0.5' and args['user'] == 'mobile' and args['password'] == 'sekret'
    assert args['bundle_id'] == 'com.doitbest.app' and args['patterns'] == ['pin']
    assert 'out' in args
    # frida tools get a real engine and default their target to the registered bundle id
    fargs = main._build_device_args('frida_recipe', {'recipe': 'keychain_dump'}, 'ASM-x')
    assert isinstance(fargs['engine'], RealFridaEngine) and fargs['target'] == 'com.doitbest.app'

def test_build_device_args_requires_registered_device(monkeypatch):
    monkeypatch.setattr(main, '_device_session', lambda aid: None)
    with pytest.raises(ExecutionError):
        main._build_device_args('ios_storage_inventory', {}, 'ASM-x')


# ---- capability gating: device tools only under device-authorizing profiles ----

def test_device_tools_gated_to_device_profiles():
    dev = {t['name'] for t in capabilities.tools_for('artifact', 'authorized_device_runtime')}
    base = {t['name'] for t in capabilities.tools_for('artifact', 'internal_disposable_uat')}
    assert 'ios_storage_inventory' in dev and 'ios_read_storage_item' in dev
    assert 'ios_storage_inventory' not in base and 'frida_recipe' not in base


# ---- auto-resolve: a validated hypothesis closes its waiting checkpoint ----

def test_validated_hypothesis_resolves_checkpoint():
    aid = main.uid('ASM'); t = main.now()
    with main.conn() as c:
        c.execute('INSERT INTO assessments(id,name,environment,status,model,transport,created_at,updated_at,scope_version,capability_profile) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (aid, 'rt', 'uat', 'awaiting_evidence', '', '{}', t, t, 1, 'authorized_device_runtime'))
        hid = main.uid('HYP')
        c.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                  (hid, aid, 'INSECURE_LOCAL_STORAGE', 'c', 'validated', '', t, t, '{}', '[]', None, 'medium', 'c'))
        cpid = main.uid('CHK')
        c.execute('INSERT INTO checkpoints(id,assessment_id,run_id,hypothesis_id,kind,title,instructions,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (cpid, aid, 'RUN-1', hid, 'ios_runtime', 'confirm storage', '{}', 'waiting', t, t))
    assert main._resolve_satisfied_checkpoints(aid) == 1
    with main.conn() as c:
        assert c.execute('SELECT status FROM checkpoints WHERE id=?', (cpid,)).fetchone()['status'] == 'satisfied'
