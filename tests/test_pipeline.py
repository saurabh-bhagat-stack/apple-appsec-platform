import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_pipeline_test')
from fastapi.testclient import TestClient
from backend.app.main import app, conn
from backend.app import pipeline as pl

c = TestClient(app)


# ---------- pure: stages per mode ----------

def test_stages_are_supersets_per_mode():
    assert pl.stages_for('static') == ['static']
    assert pl.stages_for('on_device') == ['static', 'system', 'runtime']
    assert pl.stages_for('full_live') == ['static', 'system', 'runtime', 'dynamic']


def test_unknown_or_empty_mode_gets_full_pipeline_so_legacy_is_not_narrowed():
    assert pl.stages_for('') == pl.STAGES
    assert pl.stages_for('weird') == pl.STAGES


# ---------- pure: tool -> stage ----------

def test_stage_of_tool_maps_device_and_network_correctly():
    assert pl.stage_of_tool('ios_storage_inventory', 'device_mobile') == 'system'
    assert pl.stage_of_tool('ios_filesystem_snapshot', 'device_mobile') == 'system'
    assert pl.stage_of_tool('frida_recipe', 'device_mobile') == 'runtime'
    assert pl.stage_of_tool('frida_run_script', 'device_mobile') == 'runtime'
    assert pl.stage_of_tool('graphql_introspection', 'user', network=True) == 'dynamic'
    assert pl.stage_of_tool('mcp_call', 'mcp') == 'dynamic'
    assert pl.stage_of_tool('plist_parse', 'user', network=False) == 'static'


def test_unknown_device_tool_defaults_to_runtime():
    assert pl.stage_of_tool('frida_future_tool', 'device_mobile') == 'runtime'


# ---------- pure: the mode gate ----------

def test_tool_allowed_gates_traffic_out_of_on_device():
    # on-device = no traffic: network/dynamic tools are blocked, device tools allowed
    assert pl.tool_allowed('frida_recipe', 'on_device', 'device_mobile') is True
    assert pl.tool_allowed('ios_storage_inventory', 'on_device', 'device_mobile') is True
    assert pl.tool_allowed('graphql_introspection', 'on_device', 'user', True) is False
    # full live allows everything
    assert pl.tool_allowed('graphql_introspection', 'full_live', 'user', True) is True
    # static allows no device/network tool
    assert pl.tool_allowed('frida_recipe', 'static', 'device_mobile') is False
    assert pl.tool_allowed('plist_parse', 'static', 'user') is True


# ---------- pure: plan status ----------

def test_plan_marks_dropped_vs_excluded():
    # full_live dropped to on_device: dynamic was in the chosen mode -> 'dropped'
    st = {s['stage']: s['status'] for s in pl.plan('full_live', 'on_device')}
    assert st == {'static': 'enabled', 'system': 'enabled', 'runtime': 'enabled', 'dynamic': 'dropped'}
    # on_device never included dynamic -> 'excluded'
    st2 = {s['stage']: s['status'] for s in pl.plan('on_device', 'on_device')}
    assert st2['dynamic'] == 'excluded' and st2['runtime'] == 'enabled'


# ---------- endpoint ----------

def test_pipeline_endpoint_reports_mode_and_stage_status():
    aid = c.post('/api/assessments', json={'name': 'Pipe', 'environment': 'uat', 'mode': 'on_device'}).json()['data']['id']
    d = c.get(f'/api/assessments/{aid}/pipeline').json()['data']
    assert d['mode'] == 'on_device' and d['effective_mode'] == 'on_device'
    by = {s['stage']: s for s in d['stages']}
    assert by['static']['status'] == 'enabled' and by['static']['done'] is False
    assert by['runtime']['status'] == 'enabled'
    assert by['dynamic']['status'] == 'excluded'


def test_pipeline_endpoint_reflects_bypass_drop():
    aid = c.post('/api/assessments', json={'name': 'Pipe2', 'environment': 'uat', 'mode': 'full_live'}).json()['data']['id']
    assert {s['stage']: s['status'] for s in c.get(f'/api/assessments/{aid}/pipeline').json()['data']['stages']}['dynamic'] == 'enabled'
    c.post(f'/api/assessments/{aid}/bypass-failure', json={'bypass': 'ssl_pinning'})   # full_live -> on_device
    d = c.get(f'/api/assessments/{aid}/pipeline').json()['data']
    assert d['effective_mode'] == 'on_device'
    assert {s['stage']: s['status'] for s in d['stages']}['dynamic'] == 'dropped'


def test_pipeline_endpoint_404_unknown():
    assert c.get('/api/assessments/ASM-nope/pipeline').status_code == 404
