from backend.app.net_hypotheses import derive


def test_http_signals():
    hyps, touches = derive({'http': ('E1', {
        'url': 'https://api.example.test/', 'is_https': True, 'status': 200,
        'headers': {'Server': 'nginx/1.18.0', 'Content-Type': 'application/json'},
        'set_cookie': ['sid=abc; Path=/']})})  # no Secure/HttpOnly, no HSTS, no sec headers, versioned server
    classes = {h['class'] for h in hyps}
    assert {'MISSING_HSTS', 'INSECURE_COOKIE', 'MISSING_SECURITY_HEADERS', 'VERBOSE_SERVER_HEADER'} <= classes
    assert all(h['status'] == 'discovered' and h['facts']['source'] == 'network_passive' for h in hyps)
    assert all(t['control'] in ('API8', 'MASVS-NETWORK') for t in touches)


def test_clean_https_response_has_no_header_candidates():
    hyps, _ = derive({'http': ('E', {
        'url': 'https://x.test/', 'is_https': True, 'status': 200,
        'headers': {'strict-transport-security': 'max-age=63072000', 'x-content-type-options': 'nosniff',
                    'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY'},
        'set_cookie': ['sid=abc; Secure; HttpOnly; SameSite=Strict']})})
    assert hyps == []


def test_cors_and_tls():
    hyps, _ = derive({
        'cors': ('C', {'allow_origin': '*', 'allow_credentials': 'true', 'potentially_credentialed_wildcard': True}),
        'tls': ('T', {'protocol': 'TLSv1.0'})})
    classes = {h['class'] for h in hyps}
    assert classes == {'PERMISSIVE_CORS', 'WEAK_TLS_VERSION'}
    assert next(h for h in hyps if h['class'] == 'WEAK_TLS_VERSION')['severity'] == 'medium'
