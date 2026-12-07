from backend.app.redaction import redact_text

def test_redaction():
    x=redact_text('Authorization: Bearer abc\n{"password":"secret","access_token":"tok"}')
    assert 'Bearer abc' not in x and '"secret"' not in x and '"tok"' not in x and '[REDACTED]' in x
