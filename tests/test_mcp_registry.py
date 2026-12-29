import os, tempfile
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app import mcp_client
from backend.app.secrets import VAULT

c = TestClient(app)


# ---- mcp_client response parsing (JSON + SSE) ----
def test_parse_json_and_sse():
    assert mcp_client._parse('{"a":1}', 'application/json') == [{'a': 1}]
    sse = 'event: message\ndata: {"jsonrpc":"2.0","id":1}\n\ndata: {"x":2}\n'
    objs = mcp_client._parse(sse, 'text/event-stream')
    assert {'jsonrpc': '2.0', 'id': 1} in objs and {'x': 2} in objs
    # SSE without the header still parsed via fallback
    assert mcp_client._parse('data: {"y":3}', 'application/json') == [{'y': 3}]

def test_probe_rejects_non_http():
    r = mcp_client.probe('x', transport='stdio')
    assert r['ok'] is False and 'transport' in r['error']


# ---- registry CRUD ----
def test_add_list_hides_token():
    r = c.post('/api/mcp-servers', json={'name': 'Burp', 'url': 'http://127.0.0.1:9877/mcp', 'token': 'sekrit'})
    assert r.status_code == 200
    d = r.json()['data']
    assert d['has_token'] is True and 'token' not in d and 'secret_handle' not in d
    lst = c.get('/api/mcp-servers').json()['data']
    row = [x for x in lst if x['id'] == d['id']][0]
    assert row['name'] == 'Burp' and row['has_token'] and 'token' not in row

def test_add_requires_name_and_url():
    assert c.post('/api/mcp-servers', json={'name': '', 'url': 'x'}).status_code == 400

def test_test_endpoint_roundtrips_vaulted_token(monkeypatch):
    seen = {}
    monkeypatch.setattr(mcp_client, 'probe',
                        lambda url, token=None, transport='http', timeout=10.0: seen.update(url=url, token=token) or
                        {'ok': True, 'tool_count': 7, 'server_name': 'Burp', 'protocol': '2026-07-28', 'tools': ['a']})
    sid = c.post('/api/mcp-servers', json={'name': 'B', 'url': 'http://h/mcp', 'token': 'TK'}).json()['data']['id']
    res = c.post(f'/api/mcp-servers/{sid}/test').json()['data']
    assert res['ok'] and res['tool_count'] == 7 and res['server_name'] == 'Burp'
    assert seen['token'] == 'TK' and seen['url'] == 'http://h/mcp'     # vault round-trip, stored token passed to probe
    assert 'token' not in res                                         # never echoed
    row = [x for x in c.get('/api/mcp-servers').json()['data'] if x['id'] == sid][0]
    assert row['last_status'] == 'connected' and row['tool_count'] == 7

def test_toggle():
    sid = c.post('/api/mcp-servers', json={'name': 'T', 'url': 'http://h/mcp'}).json()['data']['id']
    assert c.post(f'/api/mcp-servers/{sid}/toggle').json()['data']['enabled'] is False
    assert c.post(f'/api/mcp-servers/{sid}/toggle').json()['data']['enabled'] is True

def test_delete_clears_vault_handle():
    sid = c.post('/api/mcp-servers', json={'name': 'D', 'url': 'http://h/mcp', 'token': 'TOPSECRET'}).json()['data']['id']
    handle = next(h for h, v in VAULT._d.items() if v == 'TOPSECRET')   # white-box: confirm it was vaulted
    assert c.delete(f'/api/mcp-servers/{sid}').json()['data']['deleted'] is True
    assert handle not in VAULT._d                                        # vault entry removed on delete
    assert all(x['id'] != sid for x in c.get('/api/mcp-servers').json()['data'])

def test_test_unknown_404():
    assert c.post('/api/mcp-servers/nope/test').status_code == 404


# ---- probe dialect handling via httpx MockTransport (offline) ----
import httpx, json as _json

def _resp(obj, code=200, headers=None):
    return httpx.Response(code, headers=headers or {'content-type': 'application/json'}, text=_json.dumps(obj))

def test_probe_standard_dialect():
    def handler(req):
        body = _json.loads(req.content)
        if body['method'] == 'initialize':
            return _resp({'jsonrpc': '2.0', 'id': 1, 'result': {'protocolVersion': '2025-06-18',
                         'serverInfo': {'name': 'Std', 'version': '9'}}}, headers={'content-type': 'application/json', 'mcp-session-id': 'S1'})
        if body['method'] == 'tools/list':
            assert req.headers.get('mcp-session-id') == 'S1'
            return _resp({'jsonrpc': '2.0', 'id': 2, 'result': {'tools': [{'name': 'a'}, {'name': 'b'}]}})
        return _resp({'jsonrpc': '2.0'})
    r = mcp_client.probe('http://std/mcp', token='t', _transport=httpx.MockTransport(handler))
    assert r['ok'] and r['variant'] == 'standard' and r['tool_count'] == 2 and r['server_name'] == 'Std'

def test_probe_burp_stateless_dialect():
    def handler(req):
        body = _json.loads(req.content)
        if body['method'] == 'initialize':
            return _resp({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32022,
                         'message': 'this server does not support the initialize handshake',
                         'data': {'supported': ['2026-07-28']}}}, code=400)
        if body['method'] == 'tools/list':
            assert req.headers.get('Mcp-Method') == 'tools/list'          # stateless header required
            meta = body['params']['_meta']
            assert meta['io.modelcontextprotocol/protocolVersion'] == '2026-07-28'
            assert 'io.modelcontextprotocol/clientCapabilities' in meta
            return _resp({'jsonrpc': '2.0', 'id': 1, 'result': {'tools': [{'name': 'scan'}, {'name': 'send'}, {'name': 'scope'}]}})
        return _resp({'jsonrpc': '2.0'})
    r = mcp_client.probe('http://burp/mcp', token='t', _transport=httpx.MockTransport(handler))
    assert r['ok'] and r['variant'] == 'burp-stateless' and r['tool_count'] == 3
    assert r['protocol'] == '2026-07-28' and 'scan' in r['tools']

def test_probe_unauthorized():
    r = mcp_client.probe('http://x/mcp', _transport=httpx.MockTransport(lambda req: httpx.Response(401, text='nope')))
    assert r['ok'] is False and '401' in r['error']
