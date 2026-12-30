import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_ledger_test')
from fastapi.testclient import TestClient
from backend.app.main import app, conn, ASSESS, now
from backend.app import ledger as L

c = TestClient(app)


# ---------- pure: classification ----------

def test_binary_and_noext_are_analyzed():
    assert L.classify_file('Payload/App.app/App', 50000)['category'] == 'binary'
    assert L.classify_file('Frameworks/Foo.framework/Foo', 10)['status'] == 'analyzed'
    assert 'macho' in L.classify_file('App', 10)['analyzers']


def test_plist_db_cred_code_config_categories():
    assert L.classify_file('Info.plist', 5)['category'] == 'plist'
    assert L.classify_file('x.entitlements', 5)['category'] == 'plist'
    assert L.classify_file('data.sqlite', 5)['category'] == 'database'
    assert L.classify_file('server.pem', 5)['category'] == 'credential'
    assert L.classify_file('main.jsbundle', 5)['category'] == 'code'
    assert 'hermes' in L.classify_file('index.android.hbc', 5)['analyzers']
    assert L.classify_file('config.json', 5)['category'] == 'config'


def test_assets_are_catalogued_not_analyzed():
    for f in ('icon.png', 'clip.mp4', 'Font.ttf', 'Assets.car', 'Main.storyboardc'):
        r = L.classify_file(f, 1234)
        assert r['status'] == 'catalogued' and r['analyzers'] == [], f
        assert 'no code or secret surface' in r['reason']


def test_unknown_type_still_swept():
    r = L.classify_file('weird.xyzzy', 99)
    assert r['category'] == 'other' and r['status'] == 'analyzed'
    assert 'strings' in r['analyzers']


def test_empty_file_is_skipped_with_reason():
    r = L.classify_file('placeholder', 0)
    assert r['status'] == 'skipped' and 'empty' in r['reason']


# ---------- pure: aggregation ----------

def test_build_ledger_counts_and_completeness():
    files = [('App', 100), ('Info.plist', 20), ('icon.png', 300), ('empty', 0), ('d.sqlite', 40)]
    led = L.build_ledger(files)
    assert led['total'] == 5
    assert led['by_status'] == {'analyzed': 3, 'catalogued': 1, 'skipped': 1}
    assert led['by_category']['asset'] == 1 and led['by_category']['binary'] == 1
    # 4 of 5 accounted for (analyzed+catalogued); the empty one is the honest gap
    assert led['completeness_pct'] == 80.0
    assert led['total_bytes'] == 460 and led['analyzed_bytes'] == 160
    # skipped sorts first so gaps are visible at the top
    assert led['entries'][0]['status'] == 'skipped'


def test_all_accounted_is_100():
    led = L.build_ledger([('App', 1), ('a.png', 1)])
    assert led['completeness_pct'] == 100.0


# ---------- endpoint ----------

def test_ledger_endpoint_reads_the_extracted_workspace():
    aid = c.post('/api/assessments', json={'name': 'Led', 'environment': 'uat', 'platform': 'ios'}).json()['data']['id']
    arid = 'ART-ledgertest'
    with conn() as cx:
        cx.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)', (arid, aid, 'ipa', '/tmp/x.ipa', 'sha', 1, 'ios', now()))
    ws = ASSESS / aid / 'workspace' / arid / 'Payload' / 'App.app'
    ws.mkdir(parents=True, exist_ok=True)
    (ws / 'App').write_bytes(b'\xca\xfe\xba\xbe binary')
    (ws / 'Info.plist').write_text('<plist/>')
    (ws / 'icon.png').write_bytes(b'\x89PNG....')
    led = c.get(f'/api/assessments/{aid}/ledger').json()['data']
    assert led['total'] == 3 and led['artifacts'] == 1 and led['extracted'] == 1
    assert led['by_status']['analyzed'] == 2 and led['by_status']['catalogued'] == 1
    assert led['completeness_pct'] == 100.0


def test_ledger_endpoint_empty_when_no_workspace():
    aid = c.post('/api/assessments', json={'name': 'Led0', 'environment': 'uat'}).json()['data']['id']
    led = c.get(f'/api/assessments/{aid}/ledger').json()['data']
    assert led['total'] == 0 and led['extracted'] == 0


def test_ledger_endpoint_404_unknown():
    assert c.get('/api/assessments/ASM-none/ledger').status_code == 404
