"""Derive CANDIDATE hypotheses and coverage touches from PASSIVE network probes
(HTTP response headers/cookies, a CORS preflight, a TLS certificate), mirroring
static_hypotheses for URL/API targets. Leads only: every hypothesis is 'discovered'
with a required_evidence list; nothing here is a finding until the loop validates it."""
from __future__ import annotations
from typing import Any

# class -> (coverage control, provisional severity). API8 == "Security misconfiguration".
CLASS_COVERAGE = {
    'MISSING_HSTS':             ('API8', 'low'),
    'INSECURE_COOKIE':         ('API8', 'low'),
    'MISSING_SECURITY_HEADERS': ('API8', 'informational'),
    'VERBOSE_SERVER_HEADER':   ('API8', 'informational'),
    'PERMISSIVE_CORS':         ('API8', 'medium'),
    'WEAK_TLS_VERSION':        ('MASVS-NETWORK', 'medium'),
}


def _cov(klass: str) -> tuple[str, str]:
    return CLASS_COVERAGE.get(klass, ('API8', 'low'))


def derive(probes: dict[str, Any]) -> tuple[list[dict], list[dict]]:
    """probes: {'http': (eid, facts), 'cors': (eid, facts), 'tls': (eid, facts)}; any subset.
    facts shapes: http={'is_https','status','headers':{lower:val},'set_cookie':[str]},
    cors=cors_check facts, tls=tls_certificate facts. Returns (candidates, coverage_touches)."""
    hyps: list[dict] = []
    touches: list[dict] = []

    def hypo(klass, claim, eid, required, obs):
        control, sev = _cov(klass)
        hyps.append({'class': klass, 'claim': claim, 'status': 'discovered', 'severity': sev,
                     'evidence_ids': [eid] if eid else [],
                     'facts': {'required_evidence': required, 'observation': obs, 'source': 'network_passive'}})
        touches.append({'control': control, 'status': 'in_progress', 'evidence_ids': [eid] if eid else [],
                        'limitations': 'Passive network signal; requires impact validation before finding.'})

    if 'http' in probes:
        eid, f = probes['http']
        headers = {k.lower(): v for k, v in (f.get('headers') or {}).items()}
        if f.get('is_https') and 'strict-transport-security' not in headers:
            hypo('MISSING_HSTS', 'HTTPS response is missing Strict-Transport-Security', eid,
                 ['confirm the service is reachable over cleartext / downgradeable'], {'url': f.get('url')})
        cookies = f.get('set_cookie') or []
        weak = [c for c in cookies if 'secure' not in c.lower() or 'httponly' not in c.lower()]
        if weak:
            hypo('INSECURE_COOKIE', f'{len(weak)} Set-Cookie header(s) missing Secure/HttpOnly', eid,
                 ['confirm the cookie carries a session/credential and is exploitable'], {'count': len(weak)})
        missing = [h for h in ('x-content-type-options', 'x-frame-options', 'content-security-policy') if h not in headers]
        # X-Frame-Options or CSP frame-ancestors satisfies clickjacking defence; flag only when both absent
        if 'x-content-type-options' in missing or ('x-frame-options' in missing and 'content-security-policy' in missing):
            hypo('MISSING_SECURITY_HEADERS', f'Missing response security headers: {", ".join(missing)}', eid,
                 ['confirm a concrete impact (MIME sniffing / clickjacking) in a browser context'], {'missing': missing})
        if headers.get('x-powered-by') or (headers.get('server') and any(ch.isdigit() for ch in str(headers.get('server')))):
            hypo('VERBOSE_SERVER_HEADER', 'Response discloses server/framework version', eid,
                 ['map the disclosed version to a known vulnerability'], {'server': headers.get('server'), 'x_powered_by': headers.get('x-powered-by')})

    if 'cors' in probes:
        eid, f = probes['cors']
        if f.get('potentially_credentialed_wildcard') or (str(f.get('allow_origin') or '').endswith('attacker.invalid') and str(f.get('allow_credentials')).lower() == 'true'):
            hypo('PERMISSIVE_CORS', 'CORS reflects/permits a foreign origin with credentials', eid,
                 ['demonstrate a cross-origin authenticated read from an attacker origin'],
                 {'allow_origin': f.get('allow_origin'), 'allow_credentials': f.get('allow_credentials')})

    if 'tls' in probes:
        eid, f = probes['tls']
        proto = str(f.get('protocol') or '')
        if proto in ('TLSv1', 'TLSv1.0', 'TLSv1.1', 'SSLv3'):
            hypo('WEAK_TLS_VERSION', f'Endpoint negotiates a weak TLS version: {proto}', eid,
                 ['confirm the weak version is accepted and not merely offered'], {'protocol': proto})

    return hyps, touches
