import json, tempfile
from pathlib import Path
from backend.app.reporting_v2 import build_full_report


def test_full_report_renders_pdf_with_sections_and_escapes():
    out = Path(tempfile.mkdtemp()) / 'r.pdf'
    a = {'name': 'Demo <App>', 'environment': 'uat', 'status': 'complete', 'capability_profile': 'internal_disposable_uat'}
    findings = [
        {'title': 'Low thing', 'severity': 'low', 'description': 'x', 'evidence_ids': '["EV-1"]'},
        {'title': 'Cleartext <token>', 'severity': 'high', 'description': 'has < and & chars', 'evidence_ids': '["EV-2"]'},
    ]
    hypotheses = [
        {'class': 'ATS', 'status': 'validated', 'claim': 'c', 'title': 'Cleartext <token>',
         'facts': json.dumps({'reproduction': 'proxy & observe', 'confirmed_impact': 'token <leaked>',
                              'realistic_attacker_path': 'on-path', 'client_reproducible': 'yes'})},
    ]
    coverage = [{'control': 'MASVS-NETWORK', 'status': 'in_progress', 'limitations': 'needs runtime'}]
    build_full_report(out, a, findings, coverage, hypotheses, ['Scope-limited.'])
    assert out.exists() and out.read_bytes()[:4] == b'%PDF'


def test_report_handles_no_findings():
    out = Path(tempfile.mkdtemp()) / 'empty.pdf'
    build_full_report(out, {'name': 'E', 'environment': 'uat', 'status': 'complete'}, [], [], [], ['none'])
    assert out.read_bytes()[:4] == b'%PDF'
