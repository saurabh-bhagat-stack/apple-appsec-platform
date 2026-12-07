from pathlib import Path
import zipfile,json
from backend.app.engine import safe_extract_zip,analyze_artifact,PentesterDecision

def test_safe_extract_and_analysis(tmp_path):
    z=tmp_path/'a.ipa'
    with zipfile.ZipFile(z,'w') as f:f.writestr('Payload/App.app/Info.plist',b'notplist');f.writestr('Payload/App.app/main.jsbundle',b'https://example.test/graphql bearerToken ExpoSecureStore')
    r=safe_extract_zip(z,tmp_path/'out');assert r.status=='ok'
    results=analyze_artifact(z,tmp_path/'work',tmp_path/'ev');assert results['strings'].facts['urls']==1

def test_decision_schema():
    d=PentesterDecision(objective='x',evidence_interpretation='y',action='finish_phase',concise_reason='z');assert d.side_effect_class=='read_only'
