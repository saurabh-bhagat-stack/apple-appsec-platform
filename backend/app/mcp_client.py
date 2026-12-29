"""Generic MCP client used to TEST a configured MCP server from the platform (Stage 1: connectivity +
tool count). Pure httpx (already a dep). It supports two dialects over one URL and auto-detects which:

  * "standard"        - MCP Streamable HTTP with an initialize handshake (the legacy Burp extension on
                        9876 and most servers).
  * "burp-stateless"  - Burp Suite Pro's *built-in* MCP (9877): no initialize; every call carries an
                        `Mcp-Method` header and the handshake fields inside `params._meta`.

Protocol version is negotiated from the server's -32022 "supported" list. Tokens are passed in, never
logged. Never raises; returns {ok, tool_count, server_name, protocol, variant, tools[], error}."""
from __future__ import annotations
import json
import httpx

_CLIENT_INFO = {'name': 'apple-appsec-platform', 'version': '1'}
_PREFERRED_PROTOCOL = '2026-07-28'
_NS = 'io.modelcontextprotocol/'   # Burp stateless _meta namespace


def _parse(text: str, content_type: str | None) -> list[dict]:
    """Return every JSON-RPC object in a response body (plain JSON, or SSE 'data:' frames)."""
    objs: list[dict] = []
    ct = (content_type or '').lower()
    if 'text/event-stream' not in ct:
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


def _first(objs: list[dict], key: str):
    return next((o for o in objs if key in o), None)


def _err(objs: list[dict]) -> dict | None:
    o = _first(objs, 'error')
    return o.get('error') if o else None


def _supported(err: dict | None) -> list[str]:
    return ((err or {}).get('data') or {}).get('supported') or []


def _tools_from(objs: list[dict]) -> list:
    for o in objs:
        res = o.get('result') or {}
        if 'tools' in res:
            return res['tools'] or []
    return []


def probe(url: str, token: str | None = None, transport: str = 'http', timeout: float = 10.0,
          _transport=None) -> dict:
    """Open/ping an MCP server, list its tools, and report the outcome. `_transport` is for tests."""
    if transport != 'http':
        return {'ok': False, 'error': f'unsupported transport {transport!r} (only http in Stage 1)'}
    base = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
    if token:
        base['Authorization'] = f'Bearer {token}'

    def post(client, method, body, extra=None):
        h = dict(base)
        if extra:
            h.update(extra)
        return client.post(url, headers=h, content=json.dumps(body))

    try:
        kw = {'timeout': timeout, 'follow_redirects': True}
        if _transport is not None:
            kw['transport'] = _transport
        with httpx.Client(**kw) as client:
            # ---- try the standard initialize handshake first ----
            def init(ver):
                return post(client, 'initialize',
                            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                             'params': {'protocolVersion': ver, 'capabilities': {}, 'clientInfo': _CLIENT_INFO}})
            r = init(_PREFERRED_PROTOCOL)
            if r.status_code == 401:
                return {'ok': False, 'error': 'unauthorized (401) — token missing or wrong'}
            objs = _parse(r.text, r.headers.get('content-type'))
            err = _err(objs)
            stateless = bool(err and 'initialize handshake' in (err.get('message') or ''))
            negotiated = _PREFERRED_PROTOCOL
            if err and err.get('code') == -32022 and _supported(err):
                negotiated = _supported(err)[0]
                if not stateless:                       # standard server on a different version: retry
                    r = init(negotiated)
                    objs = _parse(r.text, r.headers.get('content-type'))
                    err = _err(objs)

            if not stateless and not err and r.status_code < 400:
                # ---- standard path: finish handshake, list tools ----
                result = (_first(objs, 'result') or {}).get('result') or {}
                sid = r.headers.get('mcp-session-id')
                ph = {'MCP-Protocol-Version': result.get('protocolVersion') or negotiated}
                if sid:
                    ph['Mcp-Session-Id'] = sid
                post(client, 'notifications/initialized', {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, ph)
                r2 = post(client, 'tools/list', {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}}, ph)
                tools = _tools_from(_parse(r2.text, r2.headers.get('content-type')))
                srv = result.get('serverInfo') or {}
                return {'ok': True, 'variant': 'standard', 'tool_count': len(tools),
                        'server_name': srv.get('name'), 'server_version': srv.get('version'),
                        'protocol': result.get('protocolVersion') or negotiated,
                        'tools': [t.get('name') for t in tools[:50]]}

            # ---- Burp stateless path: Mcp-Method header + handshake fields in params._meta ----
            def stateless_list(ver):
                meta = {_NS + 'protocolVersion': ver, _NS + 'clientCapabilities': {}, _NS + 'clientInfo': _CLIENT_INFO}
                return post(client, 'tools/list',
                            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {'_meta': meta}},
                            {'Mcp-Method': 'tools/list', 'Mcp-Protocol-Version': ver})
            r = stateless_list(negotiated)
            objs = _parse(r.text, r.headers.get('content-type'))
            err = _err(objs)
            if err and err.get('code') == -32022 and _supported(err):   # negotiate version once
                negotiated = _supported(err)[0]
                r = stateless_list(negotiated)
                objs = _parse(r.text, r.headers.get('content-type'))
                err = _err(objs)
            if err:
                return {'ok': False, 'error': err.get('message', 'tools/list failed')}
            if r.status_code >= 400:
                return {'ok': False, 'error': f'HTTP {r.status_code}'}
            tools = _tools_from(objs)
            return {'ok': True, 'variant': 'burp-stateless', 'tool_count': len(tools),
                    'server_name': 'Burp (built-in MCP)', 'protocol': negotiated,
                    'tools': [t.get('name') for t in tools[:50]]}
    except Exception as e:
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'}
