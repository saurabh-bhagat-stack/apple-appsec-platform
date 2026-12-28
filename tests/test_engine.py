from pathlib import Path
import plistlib, zipfile, json
from backend.app.engine import safe_extract_zip,analyze_artifact,deep_static_analysis,PentesterDecision

def test_safe_extract_and_analysis(tmp_path):
    z=tmp_path/'a.ipa'
    with zipfile.ZipFile(z,'w') as f:f.writestr('Payload/App.app/Info.plist',b'notplist');f.writestr('Payload/App.app/main.jsbundle',b'https://example.test/graphql bearerToken ExpoSecureStore')
    r=safe_extract_zip(z,tmp_path/'out');assert r.status=='ok'
    results=analyze_artifact(z,tmp_path/'work',tmp_path/'ev');assert results['strings'].facts['urls']==1
    # deep battery runs as part of analyze_artifact and records the static checks
    for k in ('local_storage','sqlite_inventory','installer_scripts','launch_plists','writable_paths','hermes'):
        assert k in results, f'{k} missing from deep analysis'
    assert results['local_storage'].facts['candidate_files']>=1   # main.jsbundle has 'bearerToken'

def test_deep_static_analysis_reads_apple_metadata(tmp_path):
    root=tmp_path/'Payload'/'App.app'; root.mkdir(parents=True)
    (root/'Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier':'com.example.app','NSCameraUsageDescription':'cam'}))
    (tmp_path/'App.xcprivacy').write_bytes(plistlib.dumps({'NSPrivacyTracking':True,'NSPrivacyTrackingDomains':['t.example']}))
    out=deep_static_analysis(tmp_path,tmp_path/'ev')
    assert out['usage_descriptions'].facts['count']==1
    assert out['ios_info_plist'].facts['bundle_id']=='com.example.app'
    assert out['privacy_manifest'].facts['tracking'] is True

def test_decision_schema():
    d=PentesterDecision(objective='x',evidence_interpretation='y',action='finish_phase',concise_reason='z');assert d.side_effect_class=='read_only'
