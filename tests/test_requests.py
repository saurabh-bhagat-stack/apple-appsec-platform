from backend.app.request_templates import parse_raw_http,resolve_template

def test_secret_handles():
    t=parse_raw_http('GET /x HTTP/1.1\nHost: example.test\nAuthorization: Bearer abc\n\n')
    assert 'abc' not in str(t.headers);assert resolve_template(t).headers['Authorization']=='Bearer abc'
