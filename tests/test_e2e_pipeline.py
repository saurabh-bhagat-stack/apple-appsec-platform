"""End-to-end pipeline test: a synthetic IPA driven all the way through the real
ingest -> deep static battery -> candidate hypotheses + coverage -> scope confirm ->
autonomous loop (offline stub) -> 6-gate validation -> finding -> full PDF report.

Only the LLM is stubbed; every other stage is the real code path."""
import os, tempfile, asyncio, io, json, plistlib, zipfile
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
from pathlib import Path
from fastapi.testclient import TestClient
from backend.app.main import app, agent_loop_core, conn, uid, now

c = TestClient(app)


class StubRuntime:
    def __init__(self, script):
        self.script = list(script)
        from backend.app.budgets import Usage, Budget
        self.usage, self.budget = Usage(), Budget()
    async def next(self, context):
        if self.script:
            return {'status': 'decision', 'decision': self.script.pop(0)}
        return {'status': 'no_progress', 'reason': 'done'}


def _decision(action, **kw):
    d = {'objective': 'o', 'evidence_interpretation': '', 'action': action,
         'side_effect_class': 'read_only', 'concise_reason': action}
    d.update(kw)
    return d


def _build_ipa() -> bytes:
    """A minimal but realistic IPA: an .app with an ATS-arbitrary-loads Info.plist and a
    plaintext session file that trips the sensitive-storage scan."""
    info = plistlib.dumps({
        'CFBundleIdentifier': 'com.example.demo',
        'CFBundleDisplayName': 'Demo',
        'CFBundleSupportedPlatforms': ['iPhoneOS'],
        'NSAppTransportSecurity': {'NSAllowsArbitraryLoads': True},
    })
    ents = plistlib.dumps({'keychain-access-groups': ['TEAMID.*'], 'get-task-allow': True})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('Payload/Demo.app/Info.plist', info)
        z.writestr('Payload/Demo.app/Documents/session.txt', 'auth_token=abc123 session=xyz789\n')
        z.writestr('Payload/Demo.app/Demo.entitlements', ents)
        z.writestr('Payload/Demo.app/config.json', '{"aws":"AKIAABCDEFGHIJKLMNOP"}')
    return buf.getvalue()


def test_full_pipeline_ipa_to_validated_finding_and_report():
    aid = c.post('/api/assessments', json={'name': 'E2E Demo', 'environment': 'uat',
                 'model_name': 'qwen3-14b:40k', 'transport': {'mode': 'direct'}}).json()['data']['id']

    # 1. real ingest of a synthetic IPA
    up = c.post(f'/api/assessments/{aid}/artifacts',
                files={'file': ('demo.ipa', _build_ipa(), 'application/octet-stream')})
    assert up.status_code == 200 and up.json()['data']['type'] == 'ipa'

    # 2. real deep static battery -> candidate hypotheses + coverage
    dp = c.post(f'/api/assessments/{aid}/deep-passive-analysis')
    assert dp.status_code == 200 and dp.json()['data']['candidate_hypotheses'] >= 1

    hyps = c.get(f'/api/assessments/{aid}/hypotheses').json()['data']
    ats = next((h for h in hyps if h['class'] == 'ATS_ARBITRARY_LOADS'), None)
    assert ats is not None and ats['status'] == 'discovered'
    assert any(h['class'] == 'INSECURE_LOCAL_STORAGE' for h in hyps)   # session.txt scan fired
    assert any(h['class'] == 'OVERBROAD_ENTITLEMENT' for h in hyps)    # wildcard keychain-access-groups
    assert any(h['class'] == 'DEBUGGABLE_BINARY' for h in hyps)        # get-task-allow
    assert any(h['class'] == 'EMBEDDED_SECRET_MATERIAL' for h in hyps) # AKIA key in config.json
    assert ats['evidence_ids'] and ats['evidence_ids'] != '[]'         # ios_info_plist evidence attached

    cov = {x['control']: x for x in c.get(f'/api/assessments/{aid}/coverage').json()['data']}
    assert cov['MASVS-NETWORK']['status'] == 'in_progress'
    assert cov['MASVS-STORAGE']['status'] == 'in_progress'

    # 3. authorize the artifact (static-only: no network targets)
    assert c.put(f'/api/assessments/{aid}/scope', json={'targets': []}).status_code == 200

    # 4. autonomous loop (stubbed LLM): attach the gate facts the ATS candidate still needs.
    #    protocol_evidence is already met by the deep-analysis evidence, so one update validates it.
    rid = uid('RUN')
    with conn() as cx:
        cx.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)', (rid, aid, 'running', 'PENTEST_LOOP', 'e2e', now(), now()))
    asyncio.run(agent_loop_core(aid, rid, StubRuntime([
        _decision('update_hypothesis', typed_arguments={'hypothesis_id': ats['id'], 'facts': {
            'reproduction': 'proxy the app and observe a cleartext HTTP request',
            'confirmed_impact': 'session token transmitted/observed in cleartext',
            'realistic_attacker_path': 'on-path attacker on shared Wi-Fi',
            'client_reproducible': 'yes, with a proxy', 'impact': {'cross_user_data': True}}}),
    ])))

    # 5. the candidate is validated and correlated into a finding
    after = {h['id']: h for h in c.get(f'/api/assessments/{aid}/hypotheses').json()['data']}
    assert after[ats['id']]['status'] == 'validated'
    finds = c.get(f'/api/assessments/{aid}/findings').json()['data']
    assert any(f['status'] == 'validated' and f['severity'] == 'medium' for f in finds)

    # 6. the full report renders a real PDF
    rep = c.get(f'/api/assessments/{aid}/full-report')
    assert rep.status_code == 200 and rep.content[:4] == b'%PDF'
