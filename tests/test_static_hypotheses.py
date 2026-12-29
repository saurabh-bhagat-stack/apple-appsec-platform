from backend.app.static_hypotheses import derive
from backend.app.engine import ToolResult


def _res(facts):
    return ToolResult(facts=facts)


def test_ats_arbitrary_loads_becomes_candidate():
    hyps, touches = derive({'ios_info_plist': ('EV1', _res({'ats': {'NSAllowsArbitraryLoads': True}}))})
    assert len(hyps) == 1
    h = hyps[0]
    assert h['class'] == 'ATS_ARBITRARY_LOADS'
    assert h['status'] == 'discovered'          # a lead, never validated
    assert h['evidence_ids'] == ['EV1']
    assert h['facts']['required_evidence']      # states what the gates still need
    assert any(t['control'] == 'MASVS-NETWORK' and t['status'] == 'in_progress' for t in touches)


def test_insecure_updater_http_and_missing_key():
    hyps, _ = derive({'updaters:App.app': ('EV2', _res({'feed_url': 'http://u.example/appcast.xml', 'sparkle_public_key_present': False}))})
    assert hyps and hyps[0]['class'] == 'INSECURE_UPDATE_MECHANISM' and hyps[0]['severity'] == 'medium'
    hyps2, _ = derive({'updaters:App.app': ('EV3', _res({'feed_url': 'https://u.example/appcast.xml', 'sparkle_public_key_present': False}))})
    assert hyps2 and 'signing key' in hyps2[0]['claim']
    hyps3, _ = derive({'updaters:App.app': ('EV4', _res({'feed_url': 'https://u.example/appcast.xml', 'sparkle_public_key_present': True}))})
    assert hyps3 == []                           # https + signed -> no candidate


def test_installer_and_persistence_and_storage():
    hyps, _ = derive({
        'installer_scripts': ('E1', _res({'items': [{'path': 'scripts/postinstall', 'hits': ['network_download', 'sudo_or_root']}]})),
        'launch_plists': ('E2', _res({'items': [{'label': 'com.x.helper', 'plist': 'LaunchDaemons/x.plist', 'run_at_load': True}]})),
        'local_storage': ('E3', _res({'files': [{'path': 'Documents/session.txt', 'keywords': ['token', 'session']}]})),
    })
    classes = {h['class'] for h in hyps}
    assert classes == {'INSECURE_INSTALLER_SCRIPT', 'PERSISTENCE_MECHANISM', 'INSECURE_LOCAL_STORAGE'}
    assert all(h['status'] == 'discovered' for h in hyps)


def test_declared_behavior_is_coverage_only_not_a_finding():
    hyps, touches = derive({
        'privacy_manifest': ('E5', _res({'tracking': True, 'tracking_domains': ['t.example']})),
        'hermes': ('E6', _res({'hermes_indicators': True})),
    })
    assert hyps == []                            # declared tracking / Hermes presence are not candidates
    controls = {t['control'] for t in touches}
    assert 'MASVS-PRIVACY' in controls and 'MASVS-CODE' in controls
