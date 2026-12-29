from backend.app.findings import correlate_hypotheses


def test_finding_id_is_deterministic_for_same_class_and_component():
    hyps = [{'class': 'ATS_ARBITRARY_LOADS', 'component': 'application', 'status': 'validated',
             'severity': 'medium', 'title': 'ATS', 'claim': 'c', 'evidence_ids': ['E1']}]
    a = correlate_hypotheses(hyps)
    b = correlate_hypotheses(hyps)
    assert len(a) == 1 and a[0]['id'] == b[0]['id']  # re-run yields the same id -> INSERT OR REPLACE dedups


def test_distinct_components_get_distinct_ids():
    h1 = {'class': 'X', 'target_id': 'T1', 'status': 'validated', 'severity': 'low', 'evidence_ids': []}
    h2 = {'class': 'X', 'target_id': 'T2', 'status': 'validated', 'severity': 'low', 'evidence_ids': []}
    out = correlate_hypotheses([h1, h2])
    assert len({f['id'] for f in out}) == 2
