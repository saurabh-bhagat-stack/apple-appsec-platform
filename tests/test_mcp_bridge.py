import os, tempfile, json as _json
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
import httpx
from fastapi.testclient import TestClient
from backend.app import main  # noqa: F401 (registers mcp_call)
from backend.app import mcp_client, mcp_bridge, capabilities as caps
from backend.app.secrets import VAULT

c = TestClient(main.app)


def _resp(obj, code=200, headers=None):
    return httpx.Response(code, headers=headers or {'content-type': 'application/json'}, text=_json.dumps(obj))


# ---- call_tool: standard dialect ----
def test_call_tool_standard():
    def handler(req):
        b = _json.loads(req.content)
        if b['method'] == 'initialize':
            return _resp({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'S'}}},
                         headers={'content-type':'application/json','mcp-session-id':'S1'})
        if b['method'] == 'notifications/initialized':
            return _resp({})
        if b['method'] == 'tools/call':
            assert req.headers.get('mcp-session-id') == 'S1'
            assert b['params']['name'] == 'send' and b['params']['arguments'] == {'x': 1}
            return _resp({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':'done'}],'isError':False}})
        return _resp({'jsonrpc':'2.0'})
    r = mcp_client.call_tool('http://s/mcp', tool='send', arguments={'x': 1}, token='t', _transport=httpx.MockTransport(handler))
    assert r['ok'] and r['content'][0]['text'] == 'done'


# ---- call_tool: burp-stateless dialect ----
def test_call_tool_burp_stateless():
    def handler(req):
        b = _json.loads(req.content)
        if b['method'] == 'initialize':
            return _resp({'jsonrpc':'2.0','id':1,'error':{'code':-32022,
                         'message':'this server does not support the initialize handshake',
                         'data':{'supported':['2026-07-28']}}}, code=400)
        if b['method'] == 'tools/call':
            assert req.headers.get('Mcp-Method') == 'tools/call'
            meta = b['params']['_meta']
            assert meta['io.modelcontextprotocol/protocolVersion'] == '2026-07-28'
            assert b['params']['name'] == 'scan'
            return _resp({'jsonrpc':'2.0','id':1,'result':{'content':[{'type':'text','text':'scan queued'}]}})
        return _resp({'jsonrpc':'2.0'})
    r = mcp_client.call_tool('http://burp/mcp', tool='scan', arguments={'url': 'http://x'}, token='t', _transport=httpx.MockTransport(handler))
    assert r['ok'] and 'scan queued' in r['content'][0]['text']

def test_call_tool_iserror():
    def handler(req):
        b = _json.loads(req.content)
        if b['method'] == 'initialize':
            return _resp({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{}}})
        if b['method'] == 'tools/call':
            return _resp({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':'boom'}],'isError':True}})
        return _resp({})
    r = mcp_client.call_tool('http://s/mcp', tool='x', _transport=httpx.MockTransport(handler))
    assert r['ok'] is False and r['error']


# ---- bridge tool ----
def test_bridge_blocked_when_unknown():
    r = mcp_bridge.mcp_call('nope', 'scan', resolver=lambda s: None)
    assert r.status == 'blocked'

def test_bridge_calls_resolved(monkeypatch):
    monkeypatch.setattr(mcp_bridge, 'call_tool',
                        lambda url, tool, arguments=None, token=None, transport='http', **kw:
                        {'ok': True, 'content': [{'type': 'text', 'text': 'ok'}], 'structured': {'n': 1}})
    r = mcp_bridge.mcp_call('Burp', 'scope', {'q': 1}, resolver=lambda s: ('http://b/mcp', 'TK', 'http'))
    assert r.status == 'ok' and r.facts['tool'] == 'scope' and r.facts['structured'] == {'n': 1}


# ---- capability gating: mcp_call only under MCP-authorizing profiles; composes with device ----
def test_mcp_call_gating():
    def names(profile): return {t['name'] for t in caps.tools_for('http', profile)}
    assert 'mcp_call' not in names('internal_disposable_uat')
    assert 'mcp_call' in names('authorized_external_mcp')
    assert 'mcp_call' in names('authorized_full_runtime')
    # device tools compose: full_runtime offers both device frida tools AND mcp_call
    full = {t['name'] for t in caps.tools_for('artifact', 'authorized_full_runtime')}
    assert 'mcp_call' in full and 'frida_recipe' in full
    # external_mcp does NOT unlock device tools
    assert 'frida_recipe' not in {t['name'] for t in caps.tools_for('artifact', 'authorized_external_mcp')}


# ---- resolver + catalog endpoint through the API ----
def test_resolver_and_catalog(monkeypatch):
    # add a server with a token and cached tools via the test endpoint (probe stubbed)
    sid = c.post('/api/mcp-servers', json={'name': 'Burp X', 'url': 'http://127.0.0.1:9877/mcp', 'token': 'TKN'}).json()['data']['id']
    monkeypatch.setattr(mcp_client, 'probe',
                        lambda url, token=None, transport='http', **kw:
                        {'ok': True, 'tool_count': 2, 'variant': 'burp-stateless', 'protocol': '2026-07-28',
                         'tools': ['scan', 'send'],
                         'tools_full': [{'name': 'scan', 'description': 'active scan', 'input_schema': {'properties': {'url': {}}, 'required': ['url']}},
                                        {'name': 'send', 'description': 'repeater', 'input_schema': {'properties': {'request': {}}}}]})
    c.post(f'/api/mcp-servers/{sid}/test')
    cat = c.get('/api/mcp-tools').json()['data']
    burp = [s for s in cat if s['server'] == 'Burp X'][0]
    assert {t['name'] for t in burp['tools']} == {'scan', 'send'}
    # resolver returns the vaulted token for the enabled server
    url, token, transport = main._mcp_resolve('Burp X')
    assert url.endswith('/mcp') and token == 'TKN'
    # disabled -> resolver returns None
    c.post(f'/api/mcp-servers/{sid}/toggle')
    assert main._mcp_resolve('Burp X') is None


# ---- re-save token endpoint (no duplicate server, replaces vault handle) ----
def test_set_mcp_token_endpoint():
    r = c.post('/api/mcp-servers', json={'name': 'ReTok', 'url': 'http://127.0.0.1:9999/mcp', 'token': None})
    sid = r.json()['data']['id']
    assert r.json()['data']['has_token'] is False
    # set a token
    assert c.post(f'/api/mcp-servers/{sid}/token', json={'token': 'tok-A'}).json()['data']['ok'] is True
    row = next(s for s in c.get('/api/mcp-servers').json()['data'] if s['id'] == sid)
    assert row['has_token'] is True
    # re-save replaces the handle but keeps one server (no duplicate)
    before = [s['id'] for s in c.get('/api/mcp-servers').json()['data']]
    assert c.post(f'/api/mcp-servers/{sid}/token', json={'token': 'tok-B'}).json()['data']['ok'] is True
    after = [s['id'] for s in c.get('/api/mcp-servers').json()['data']]
    assert before == after  # same servers, no duplicate created
    # empty token rejected, unknown id 404
    assert c.post(f'/api/mcp-servers/{sid}/token', json={'token': '  '}).status_code == 400
    assert c.post('/api/mcp-servers/nope/token', json={'token': 'x'}).status_code == 404


# ---- token-env binding + startup seed (static token, survives restart) ----
def test_token_env_bind_and_seed():
    os.environ['TESTSEED_TOK'] = 'seed-value-123'
    # create with a token_env that is present in the environment -> seeded on add
    r = c.post('/api/mcp-servers', json={'name': 'EnvTok', 'url': 'http://127.0.0.1:9998/mcp', 'token_env': 'TESTSEED_TOK'})
    sid = r.json()['data']['id']
    assert r.json()['data']['has_token'] is True
    assert r.json()['data']['token_env'] == 'TESTSEED_TOK'
    # simulate a restart: clear the vault; the stored handle is now stale
    from backend.app.secrets import VAULT as V
    V.clear()
    # startup seed re-populates connectors bound to a present env var
    seeded = main._seed_mcp_tokens_from_env()
    assert sid in seeded
    row = next(s for s in c.get('/api/mcp-servers').json()['data'] if s['id'] == sid)
    assert row['has_token'] is True
    # and the seeded handle resolves to the env value
    import sqlite3
    with main.conn() as cc:
        h = cc.execute('SELECT secret_handle FROM mcp_servers WHERE id=?', (sid,)).fetchone()['secret_handle']
    assert V.get(h) == 'seed-value-123'

def test_token_env_endpoint_missing_var():
    # binding to an unset env var stores the name but seeds nothing
    r = c.post('/api/mcp-servers', json={'name': 'EnvTok2', 'url': 'http://127.0.0.1:9997/mcp'})
    sid = r.json()['data']['id']
    resp = c.post(f'/api/mcp-servers/{sid}/token-env', json={'token_env': 'NOPE_NOT_SET_VAR'}).json()['data']
    assert resp['token_env'] == 'NOPE_NOT_SET_VAR' and resp['env_present'] is False and resp['seeded'] is False
    row = next(s for s in c.get('/api/mcp-servers').json()['data'] if s['id'] == sid)
    assert row['token_env'] == 'NOPE_NOT_SET_VAR' and row['has_token'] is False
    # clearing the binding
    assert c.post(f'/api/mcp-servers/{sid}/token-env', json={'token_env': ''}).json()['data']['token_env'] == ''
