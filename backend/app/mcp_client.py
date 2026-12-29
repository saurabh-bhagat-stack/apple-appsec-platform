"""Generic MCP client. Supports two dialects over one HTTP URL and auto-detects which:

  * "standard"        - MCP Streamable HTTP with an initialize handshake (legacy Burp ext on 9876, most servers).
  * "burp-stateless"  - Burp Suite Pro's built-in MCP (9877): no initialize; every call carries an
                        `Mcp-Method` header and the handshake fields inside `params._meta`.

probe() opens/pings a server and lists its tools (with schemas). call_tool() invokes one tool. Protocol
version is negotiated from the server's -32022 "supported" list. Tokens are passed in, never logged.
Neither function raises; both return a dict with an `ok`/`error` shape."""
from __future__ import annotations
import json
import httpx

_CLIENT_INFO = {'name': 'apple-appsec-platform', 'version': '1'}
_PREFERRED_PROTOCOL = '2026-07-28'
_NS = 'io.modelcontextprotocol/'   # Burp stateless _meta namespace


def _parse(text: str, content_type: str | None) -> list[dict]:
    """Return every JSON-RPC object in a response body (plain JSON, or SSE 'data:' frames)."""
    objs: list[dict] = []
    if 'text/event-stream' not in (content_type or '').lower():
        try:
            return [json.loads(text)]
        except Exception:
            pass  # fall through to line parsing (some servers send SSE without the header)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('data:'):
            try:
                objs.append(json.loads(line[5:].strip()))
            except Exception:
                pass
    return objs


def _first(objs, key):
    return next((o for o in objs if key in o), None)

def _err(objs):
    o = _first(objs, 'error')
    return o.get('error') if o else None

def _supported(err):
    return ((err or {}).get('data') or {}).get('supported') or []

def _result(objs):
    o = _first(objs, 'result')
    return (o.get('result') if o else None) or {}


def _headers(token, extra=None):
    h = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
    if token:
        h['Authorization'] = f'Bearer {token}'
    if extra:
        h.update(extra)
    return h


def _client(timeout, _transport):
    kw = {'timeout': timeout, 'follow_redirects': True}
    if _transport is not None:
        kw['transport'] = _transport
    return httpx.Client(**kw)


def _detect(client, url, token):
    """Negotiate dialect + protocol version via an initialize attempt.
    Returns (variant, session_id, protocol, server_info, error). variant in {'standard','burp-stateless'}."""
    def init(ver):
        return client.post(url, headers=_headers(token),
                           content=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                               'params': {'protocolVersion': ver, 'capabilities': {}, 'clientInfo': _CLIENT_INFO}}))
    r = init(_PREFERRED_PROTOCOL)
    if r.status_code == 401:
        return (None, None, None, None, 'unauthorized (401) — token missing or wrong')
    objs = _parse(r.text, r.headers.get('content-type'))
    err = _err(objs)
    negotiated = _PREFERRED_PROTOCOL
    if err and err.get('code') == -32022 and _supported(err):
        negotiated = _supported(err)[0]
    if err and 'initialize handshake' in (err.get('message') or ''):
        return ('burp-stateless', None, negotiated, {}, None)        # stateless dialect; no session
    if err and err.get('code') == -32022:                            # standard server on another version: retry
        r = init(negotiated)
        objs = _parse(r.text, r.headers.get('content-type'))
        err = _err(objs)
    if err:
        return (None, None, None, None, err.get('message', 'initialize failed'))
    if r.status_code >= 400:
        return (None, None, None, None, f'HTTP {r.status_code}')
    res = _result(objs)
    sid = r.headers.get('mcp-session-id')
    # standard servers want notifications/initialized before further calls
    ph = {'MCP-Protocol-Version': res.get('protocolVersion') or negotiated}
    if sid:
        ph['Mcp-Session-Id'] = sid
    client.post(url, headers=_headers(token, ph),
                content=json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}))
    return ('standard', sid, res.get('protocolVersion') or negotiated, res.get('serverInfo') or {}, None)


def _std_headers(token, sid, proto):
    extra = {'MCP-Protocol-Version': proto}
    if sid:
        extra['Mcp-Session-Id'] = sid
    return _headers(token, extra)

def _stateless_params(proto, extra):
    meta = {_NS + 'protocolVersion': proto, _NS + 'clientCapabilities': {}, _NS + 'clientInfo': _CLIENT_INFO}
    return {'_meta': meta, **extra}


def _rpc(client, url, token, variant, sid, proto, method, params):
    """Issue one JSON-RPC method in whichever dialect, returning parsed objects."""
    if variant == 'burp-stateless':
        extra = {'Mcp-Method': method, 'Mcp-Protocol-Version': proto}
        if 'name' in params:                              # tools/call also needs the tool name as a header
            extra['Mcp-Name'] = params['name']
        r = client.post(url, headers=_headers(token, extra),
                        content=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method,
                                            'params': _stateless_params(proto, params)}))
    else:
        r = client.post(url, headers=_std_headers(token, sid, proto),
                        content=json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': method, 'params': params}))
    return r, _parse(r.text, r.headers.get('content-type'))


def probe(url, token=None, transport='http', timeout=10.0, _transport=None) -> dict:
    """Open/ping an MCP server and list its tools (name/description/inputSchema)."""
    if transport != 'http':
        return {'ok': False, 'error': f'unsupported transport {transport!r} (only http in Stage 1)'}
    try:
        with _client(timeout, _transport) as client:
            variant, sid, proto, srv, err = _detect(client, url, token)
            if err:
                return {'ok': False, 'error': err}
            r, objs = _rpc(client, url, token, variant, sid, proto, 'tools/list', {})
            e = _err(objs)
            if e and e.get('code') == -32022 and _supported(e):      # stateless version re-negotiation
                proto = _supported(e)[0]
                r, objs = _rpc(client, url, token, variant, sid, proto, 'tools/list', {})
                e = _err(objs)
            if e:
                return {'ok': False, 'error': e.get('message', 'tools/list failed')}
            tools = _result(objs).get('tools') or []
            full = [{'name': t.get('name'), 'description': t.get('description'),
                     'input_schema': t.get('inputSchema') or t.get('input_schema')} for t in tools]
            return {'ok': True, 'variant': variant, 'tool_count': len(tools),
                    'server_name': (srv or {}).get('name') or ('Burp (built-in MCP)' if variant == 'burp-stateless' else None),
                    'server_version': (srv or {}).get('version'), 'protocol': proto,
                    'tools': [t['name'] for t in full[:50]], 'tools_full': full[:100]}
    except Exception as e:
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'}


def call_tool(url, tool, arguments=None, token=None, transport='http', timeout=30.0, _transport=None) -> dict:
    """Invoke one tool by name. Returns {ok, content, structured, raw, error}."""
    if transport != 'http':
        return {'ok': False, 'error': f'unsupported transport {transport!r}'}
    try:
        with _client(timeout, _transport) as client:
            variant, sid, proto, srv, err = _detect(client, url, token)
            if err:
                return {'ok': False, 'error': err}
            params = {'name': tool, 'arguments': arguments or {}}
            r, objs = _rpc(client, url, token, variant, sid, proto, 'tools/call', params)
            e = _err(objs)
            if e and e.get('code') == -32022 and _supported(e):
                proto = _supported(e)[0]
                r, objs = _rpc(client, url, token, variant, sid, proto, 'tools/call', params)
                e = _err(objs)
            if e:
                return {'ok': False, 'error': e.get('message', 'tools/call failed')}
            res = _result(objs)
            return {'ok': not res.get('isError', False), 'content': res.get('content'),
                    'structured': res.get('structuredContent'), 'raw': res,
                    'error': 'tool reported isError' if res.get('isError') else None}
    except Exception as e:
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'}
