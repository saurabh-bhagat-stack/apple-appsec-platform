"""Candidate auto-resolution — research the *identifier*, never the *value*.

Static analysis produces candidate leads that often hinge on a knowledge gap, not a missing
runtime proof: *what is this SDK / what kind of key is this / is this entitlement dangerous /
what does CVE-XXXX allow?* Those don't need a device — they need knowledge. This module lets the
agent close them by researching the identifier on the web, under a HARD guardrail:

    Search names, identifiers, techniques, CVEs and libraries only.
    NEVER send key values, app bytes, strings, secrets, URLs, hosts, bundle ids or emails out.

The guardrail is code-enforced here (not merely asked of the model): `sanitize_query` strips every
value-like or app-specific token before any query leaves the process, and `web_search` refuses a
query that has nothing safe left. The query *builder* only ever emits generic, class-derived terms.

Pure + dependency-free (except the tool fn, which imports ToolResult), so the guardrail is trivially
testable and the search backend is pluggable/offline-honest (it never fabricates a result).
"""
from __future__ import annotations
import json
import os
import re
import urllib.parse
import urllib.request

# ---- guardrail: what must never be sent out -------------------------------------------------

# Known secret/credential prefixes — if a token starts like one of these it is a value, not a name.
_SECRET_PREFIX = re.compile(r'^(AIza|sk-|sk_live|sk_test|pk_live|rk_live|ghp_|gho_|ghs_|ghu_|github_pat_|'
                            r'xox[baprs]-|AKIA|ASIA|ya29\.|AccountKey=|-----BEGIN|glpat-|shpat_|SG\.)', re.I)
_JWT = re.compile(r'^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$')
_HEXBLOB = re.compile(r'^[0-9a-fA-F]{16,}$')
# base64 of real bytes almost always carries a digit or +/=; require one so a long CamelCase
# identifier (e.g. NSAllowsArbitraryLoads) is NOT mistaken for a blob.
_B64BLOB = re.compile(r'^(?=.*[0-9+/=])[A-Za-z0-9+/]{20,}={0,2}$')
_IPV4 = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
_EMAIL = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
# 3+ dot-separated labels = a hostname or a reverse-DNS bundle id — app-specific, so out it goes.
_DOTTED_HOST = re.compile(r'^[A-Za-z0-9*_-]+(\.[A-Za-z0-9*_-]+){2,}\.?$')
# CVEs are identifiers we WANT to keep even though they contain digits/dashes.
_CVE = re.compile(r'^CVE-\d{4}-\d{3,}$', re.I)
# A generic identifier worth searching: mostly letters, maybe digits/._- , not a blob.
_IDENT = re.compile(r'^[A-Za-z][A-Za-z0-9._+-]{0,39}$')


def is_value_like(token: str) -> bool:
    """True if a token is a value/secret/app-specific string that must never be searched."""
    t = (token or '').strip().strip('"\'.,;:()[]{}<>')
    if not t:
        return False
    if _CVE.match(t):
        return False                      # CVE ids are safe identifiers
    if '://' in t or _EMAIL.match(t) or _IPV4.match(t):
        return True                       # URLs / emails / IPs are app-specific or leaky
    if _SECRET_PREFIX.match(t) or _JWT.match(t) or _HEXBLOB.match(t) or _B64BLOB.match(t):
        return True                       # secret-shaped
    if _DOTTED_HOST.match(t):
        return True                       # hostnames and reverse-DNS bundle ids
    if len(t) > 40:
        return True                       # overlong -> almost certainly a blob/value
    # mixed-case + digits + long = high-entropy token (api keys, session ids…)
    if len(t) >= 16 and any(c.isdigit() for c in t) and any(c.islower() for c in t) and any(c.isupper() for c in t):
        return True
    return False


def sanitize_query(q: str):
    """Return (clean_query, dropped_terms). Drops every value-like/app-specific token; keeps generic
    identifiers. Caps length. If nothing safe remains, clean_query is ''."""
    toks = re.split(r'\s+', (q or '').strip())
    keep, dropped = [], []
    for tok in toks:
        if not tok:
            continue
        if is_value_like(tok):
            dropped.append(tok)
        else:
            keep.append(tok.strip('"\'.,;:()[]{}<>'))
    clean = ' '.join(t for t in keep if t)[:120].strip()
    if len(re.sub(r'[^A-Za-z0-9]', '', clean)) < 3:   # nothing meaningful left
        clean = ''
    return clean, dropped


# ---- query builder: generic, class-derived questions ----------------------------------------

# hypothesis class -> a generic research question (identifier-only, no app specifics).
_CLASS_QUERY = {
    'EMBEDDED_SECRET_MATERIAL': 'embedded {id} key type scope and access it grants iOS',
    'CLIENT_IDENTIFIER_RESTRICTION': '{id} client identifier restriction best practice',
    'ATS_ARBITRARY_LOADS': 'iOS App Transport Security NSAllowsArbitraryLoads security risk',
    'ATS_INSECURE_EXCEPTION': 'iOS ATS NSExceptionAllowsInsecureHTTPLoads risk',
    'ATS_TLS_DOWNGRADE': 'iOS ATS minimum TLS version downgrade risk',
    'INSECURE_UPDATE_MECHANISM': '{id} in-app update mechanism security iOS',
    'OVERBROAD_ENTITLEMENT': 'iOS entitlement {id} security implications',
    'CUSTOM_URL_SCHEME': 'iOS custom URL scheme hijacking risk',
    'DEBUGGABLE_BINARY': 'iOS get-task-allow debuggable production binary risk',
    'INSECURE_LOCAL_STORAGE': 'iOS insecure local storage of sensitive data risk',
    'PERSISTENCE_MECHANISM': 'macOS {id} persistence mechanism security',
    'DEV_PROVISIONING_PROFILE': 'iOS development provisioning profile in production risk',
    'BINARY_ENCRYPTION': 'iOS app binary encryption cryptid App Store',
}
_SAFE_FACT_KEYS = ('library', 'sdk', 'framework', 'key_type', 'provider', 'kind',
                   'identifier_type', 'entitlement', 'cve', 'technique', 'mechanism', 'scheme_type')


def _safe_id_from_facts(facts: dict):
    """Pick one generic identifier from a candidate's facts for the query — only from whitelisted,
    non-value keys, and only if it passes the guardrail."""
    for k in _SAFE_FACT_KEYS:
        v = facts.get(k)
        if isinstance(v, str) and v.strip() and not is_value_like(v.strip()):
            return v.strip()
    return ''


def queries_for_candidate(klass: str, facts: dict):
    """Build 1-2 safe, generic search queries for a candidate. Never uses the candidate's value/secret."""
    facts = facts or {}
    ident = _safe_id_from_facts(facts)
    tmpl = _CLASS_QUERY.get(klass or '', '{id} iOS application security')
    q = tmpl.replace('{id}', ident).replace('  ', ' ').strip()
    clean, _ = sanitize_query(q)
    out = []
    if clean:
        out.append(clean)
    cve = facts.get('cve')
    if isinstance(cve, str) and _CVE.match(cve.strip()):
        out.append(f'{cve.strip()} impact and affected versions')
    return out[:2]


def resolution_from_chain(chain):
    """If the agent used web_search on this objective, extract {method, query, citations} to stamp on
    the resolved candidate. Best-effort: parses the chain digest, falls back to regex. Returns None if
    no web_search step is present."""
    if not chain:
        return None
    for step in reversed(chain):
        if not isinstance(step, dict):
            continue
        if step.get('kind') == 'tool' and step.get('tool') == 'web_search' and step.get('status') in ('ok', 'limited'):
            kf = step.get('key_facts') or ''
            query, citations = '', []
            try:
                obj = json.loads(kf)
                query = obj.get('query') or ''
                citations = [r.get('url') for r in (obj.get('results') or []) if isinstance(r, dict) and r.get('url')]
            except Exception:
                m = re.search(r'"query"\s*:\s*"([^"]{0,120})"', kf)
                query = m.group(1) if m else ''
                citations = re.findall(r'https?://[^\s"\\]{1,120}', kf)
            return {'method': 'web_search', 'query': query, 'citations': citations[:5]}
    return None


# ---- the web_search tool (network; offline-honest; never fabricates) -------------------------

_UA = 'Mozilla/5.0 (compatible; appsec-research/1.0)'   # generic — carries no user/project identity


def _fetch(url: str, timeout: int):
    req = urllib.request.Request(url, headers={'User-Agent': _UA, 'Accept': 'text/html,application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (identifier-only queries, generic UA)
        return r.status, r.read().decode('utf-8', 'replace')


# DuckDuckGo Lite: anchors carry class='result-link' (single-quoted, attr order varies) and the href is
# a /l/?uddg=<url-encoded real url> redirect. Match the whole tag, then pull href + decode uddg.
_DDG_A = re.compile(r"<a\s+([^>]*?class=['\"]?result-link['\"]?[^>]*)>(.*?)</a>", re.I | re.S)
_HREF = re.compile(r"href=['\"]([^'\"]+)['\"]", re.I)
_UDDG = re.compile(r'uddg=([^&]+)')
_TAGS = re.compile(r'<[^>]+>')


def _ddg_href(attrs: str) -> str:
    m = _HREF.search(attrs or '')
    href = m.group(1) if m else ''
    u = _UDDG.search(href)
    if u:
        href = urllib.parse.unquote(u.group(1))
    if href.startswith('//'):
        href = 'https:' + href
    return href


def _search_backend(query: str, max_results: int, timeout: int):
    """Returns (results, limitation). results: [{title,url,snippet}]. Never raises; never fabricates.
    Pluggable: APPLE_APPSEC_SEARCH_URL (a JSON GET endpoint) first, else DuckDuckGo Lite HTML."""
    if os.environ.get('APPLE_APPSEC_SEARCH_DISABLE'):
        return [], 'web search disabled (APPLE_APPSEC_SEARCH_DISABLE) — candidate left unconfirmed, not resolved'
    custom = os.environ.get('APPLE_APPSEC_SEARCH_URL')
    try:
        if custom:
            sep = '&' if '?' in custom else '?'
            status, body = _fetch(f'{custom}{sep}q={urllib.parse.quote(query)}', timeout)
            if status != 200:
                return [], f'search endpoint returned HTTP {status}'
            data = json.loads(body)
            rows = data.get('results', data) if isinstance(data, dict) else data
            out = [{'title': str(r.get('title', ''))[:160], 'url': str(r.get('url', r.get('href', '')))[:200],
                    'snippet': str(r.get('snippet', r.get('body', '')))[:300]}
                   for r in (rows or []) if isinstance(r, dict)][:max_results]
            return out, ('' if out else 'search endpoint returned no results')
        status, body = _fetch('https://lite.duckduckgo.com/lite/?q=' + urllib.parse.quote(query), timeout)
        if status != 200:
            return [], f'search returned HTTP {status}'
        out = []
        for attrs, text in _DDG_A.findall(body):
            href = _ddg_href(attrs)
            if not href.startswith('http'):
                continue
            out.append({'title': _TAGS.sub('', text).strip()[:160], 'url': href[:200], 'snippet': ''})
            if len(out) >= max_results:
                break
        return out, ('' if out else 'no parseable results from search backend')
    except Exception as e:
        return [], f'search backend unreachable (offline or blocked): {type(e).__name__} — candidate left unconfirmed, not resolved'


def web_search(query: str = '', max_results: int = 5, timeout: int = 15, **_ignored):
    """Research an identifier on the web. Enforces the identifier-only guardrail, then searches.
    Returns a ToolResult: 'blocked' if the query is only value-like material (refused to leak),
    'limited' if no backend is reachable (honest — nothing fabricated), else 'ok' with results."""
    from backend.app.engine import ToolResult
    clean, dropped = sanitize_query(query)
    if not clean:
        return ToolResult(status='blocked', facts={'requested': (query or '')[:120], 'dropped_terms': dropped[:10]},
                          limitations=['Query contained only value-like or app-specific terms; refused to send values '
                                       'out (identifier-only rule). Restate the search as a generic identifier.'])
    try:
        max_results = max(1, min(int(max_results or 5), 10))
    except Exception:
        max_results = 5
    results, lim = _search_backend(clean, max_results, timeout)
    status = 'ok' if results else 'limited'
    facts = {'query': clean, 'results': results, 'result_count': len(results)}
    if dropped:
        facts['dropped_terms'] = dropped[:10]
    return ToolResult(status=status, facts=facts, limitations=([lim] if lim else []))
