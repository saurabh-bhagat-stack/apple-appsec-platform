import os
os.environ.setdefault('APPLE_APPSEC_DATA', '/tmp/aas_research_test')
import json
import pytest
from fastapi.testclient import TestClient
from backend.app.main import app, conn, now
from backend.app import research as R
from backend.app import pipeline as P
from backend.app import capabilities as C

c = TestClient(app)


# ---------- guardrail: is_value_like ----------

def test_rejects_secrets_and_app_specifics():
    for v in ('AIzaSyD1234567890abcdefgh_FAKE', 'sk-ABCDEF1234567890abcd',
              'ghp_ABCdef1234567890ABCdef1234', 'eyJhbGci.eyJzdWIi.sig12345',
              'deadbeefcafebabe0011', 'api.internal.example.com', 'com.vendor.myapp',
              'https://x.com/a?token=secret', 'user@example.com', '10.0.0.1',
              'AbC123dEf456GhI789'):
        assert R.is_value_like(v) is True, v


def test_keeps_generic_identifiers_and_cves():
    for v in ('AFNetworking', 'OpenSSL', 'Firebase', 'NSAllowsArbitraryLoads',
              'CVE-2023-1234', 'get-task-allow', 'keychain'):
        assert R.is_value_like(v) is False, v


# ---------- guardrail: sanitize_query ----------

def test_sanitize_drops_values_keeps_names():
    clean, dropped = R.sanitize_query('AFNetworking pinning AIzaSyD1234567890abcdef_FAKE https://x.com/a?k=1')
    assert clean == 'AFNetworking pinning'
    assert any('AIza' in d for d in dropped) and any('http' in d for d in dropped)


def test_sanitize_empty_when_only_values():
    clean, dropped = R.sanitize_query('AIzaSyD1234567890abcdef_FAKE com.vendor.app 10.0.0.1')
    assert clean == '' and len(dropped) == 3


# ---------- query builder ----------

def test_queries_use_safe_fact_never_value():
    qs = R.queries_for_candidate('EMBEDDED_SECRET_MATERIAL', {'key_type': 'Google Maps API key', 'value': 'AIzaSyFAKE1234567890'})
    assert qs and 'Google Maps API key' in qs[0]
    assert all('AIza' not in q for q in qs)


def test_queries_generic_fallback_and_cve():
    assert R.queries_for_candidate('ATS_ARBITRARY_LOADS', {})[0]
    qs = R.queries_for_candidate('BINARY_ENCRYPTION', {'cve': 'CVE-2021-9999'})
    assert any('CVE-2021-9999' in q for q in qs)


# ---------- resolution_from_chain ----------

def test_resolution_extracted_from_chain():
    chain = [{'kind': 'tool', 'tool': 'web_search', 'status': 'ok',
              'key_facts': json.dumps({'query': 'AFNetworking pinning', 'results': [{'url': 'https://owasp.org/x'}]})},
             {'kind': 'reason', 'action': 'close_hypothesis'}]
    r = R.resolution_from_chain(chain)
    assert r['method'] == 'web_search' and r['query'] == 'AFNetworking pinning'
    assert r['citations'] == ['https://owasp.org/x']


def test_resolution_none_without_web_search():
    assert R.resolution_from_chain([{'kind': 'tool', 'tool': 'plist_parse', 'status': 'ok', 'key_facts': '{}'}]) is None


def test_resolution_regex_fallback_on_truncated_json():
    chain = [{'kind': 'tool', 'tool': 'web_search', 'status': 'ok',
              'key_facts': '{"query": "OpenSSL CVE", "results": [{"url": "https://nvd.nist.gov/abc'}]
    r = R.resolution_from_chain(chain)
    assert r['query'] == 'OpenSSL CVE' and r['citations'] == ['https://nvd.nist.gov/abc']


# ---------- web_search tool ----------

def test_web_search_blocks_value_only_query():
    r = R.web_search(query='AIzaSyD1234567890abcdef_FAKE https://x.com/a?token=abc')
    assert r.status == 'blocked'
    assert r.facts['dropped_terms'] and r.limitations


def test_web_search_offline_is_limited_not_faked(monkeypatch):
    monkeypatch.setenv('APPLE_APPSEC_SEARCH_DISABLE', '1')
    r = R.web_search(query='AFNetworking certificate pinning')
    assert r.status == 'limited' and r.facts['results'] == [] and r.limitations


def test_web_search_uses_backend_and_sends_only_sanitized_query(monkeypatch):
    monkeypatch.delenv('APPLE_APPSEC_SEARCH_DISABLE', raising=False)
    monkeypatch.setenv('APPLE_APPSEC_SEARCH_URL', 'https://search.local/api')
    sent = {}

    def fake_fetch(url, timeout):
        sent['url'] = url
        return 200, json.dumps({'results': [{'title': 'SSL pinning', 'url': 'https://owasp.org/pinning', 'snippet': 'how to'}]})

    monkeypatch.setattr(R, '_fetch', fake_fetch)
    r = R.web_search(query='AFNetworking pinning AIzaSyD1234567890abcdef_FAKE')
    assert r.status == 'ok' and r.facts['result_count'] == 1
    assert r.facts['results'][0]['url'] == 'https://owasp.org/pinning'
    assert 'AIza' not in sent['url'] and 'AFNetworking' in sent['url']   # value never left the process


# ---------- pipeline + capability gating ----------

def test_web_search_is_static_stage_and_allowed_in_every_mode():
    assert P.stage_of_tool('web_search', 'research', True) == 'static'
    for mode in ('static', 'on_device', 'full_live'):
        assert P.tool_allowed('web_search', mode, 'research', True) is True


def test_web_search_permitted_for_every_profile_and_artifact_kind():
    for prof in ('internal_disposable_uat', 'read_only_prod', 'authorized_device_runtime'):
        assert C.tool_permitted('web_search', 'artifact', prof) is True


# ---------- candidates endpoint ----------

def test_candidates_endpoint_buckets_by_resolution():
    aid = c.post('/api/assessments', json={'name': 'Cand', 'environment': 'uat'}).json()['data']['id']
    def hyp(hid, status, facts):
        with conn() as cx:
            cx.execute('INSERT INTO hypotheses(id,assessment_id,class,claim,status,reason,created_at,updated_at,facts,evidence_ids,target_id,severity,title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (hid, aid, 'EMBEDDED_SECRET_MATERIAL', 'claim', status, '', now(), now(), json.dumps(facts), '[]', None, 'low', 't'))
    hyp(f'{aid}-v', 'validated', {})
    hyp(f'{aid}-r', 'rejected', {'resolution': {'method': 'web_search', 'query': 'q', 'citations': ['https://a/b']}})
    hyp(f'{aid}-rw', 'needs_work', {'resolution': {'method': 'web_search', 'query': 'q2', 'citations': []}})   # resolved though still needs_work
    hyp(f'{aid}-u', 'discovered', {})
    d = c.get(f'/api/assessments/{aid}/candidates').json()['data']
    assert d['counts'] == {'validated': 1, 'resolved': 2, 'unconfirmed': 1}
    assert d['resolved'][0]['resolution'] or d['resolved'][1]['resolution']
    assert d['unconfirmed'][0]['id'] == f'{aid}-u'
