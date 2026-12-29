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


def test_ats_additional_keys_and_tls_downgrade():
    hyps, _ = derive({'ios_info_plist': ('EV', _res({'ats': {
        'NSAllowsArbitraryLoadsInWebContent': True,
        'NSAllowsArbitraryLoadsForMedia': True,
        'NSAllowsLocalNetworking': True,
        'NSExceptionDomains': {
            'legacy.example': {'NSExceptionMinimumTLSVersion': 'TLSv1.0'},
            'tp.example': {'NSThirdPartyExceptionAllowsInsecureHTTPLoads': True},
        }}}))})
    classes = {h['class'] for h in hyps}
    assert classes == {'ATS_WEBCONTENT_LOADS', 'ATS_MEDIA_LOADS', 'ATS_LOCAL_NETWORKING', 'ATS_TLS_DOWNGRADE', 'ATS_INSECURE_EXCEPTION'}
    assert all(h['status'] == 'discovered' for h in hyps)
    assert next(h for h in hyps if h['class'] == 'ATS_TLS_DOWNGRADE')['severity'] == 'medium'


def test_mac_persistence_and_usage_descriptions_are_coverage_touches():
    hyps, touches = derive({
        'mac_persistence': ('E7', _res({'persistence_items': 3})),
        'usage_descriptions': ('E8', _res({'count': 5})),
    })
    assert hyps == []                            # neither is a candidate on its own
    byc = {t['control']: t for t in touches}
    assert byc['MASVS-PLATFORM']['status'] == 'in_progress'
    assert 'MASVS-PRIVACY' in byc


def test_url_scheme_entitlement_and_secret_candidates():
    hyps, _ = derive({
        'ios_info_plist': ('E1', _res({'url_types': [{'CFBundleURLSchemes': ['demoapp', 'demo-oauth']}]})),
        'entitlements': ('E2', _res({'items': [{'path': 'Demo.app/Demo.entitlements', 'entitlements': {
            'keychain-access-groups': ['ABCDE.*'],
            'com.apple.developer.associated-domains': ['applinks:*'],
            'get-task-allow': True}}]})),
        'embedded_secrets': ('E3', _res({'items': [{'path': 'Demo.app/config.plist', 'kinds': ['aws_access_key_id']}]})),
    })
    classes = sorted(h['class'] for h in hyps)
    assert classes == ['CUSTOM_URL_SCHEME', 'DEBUGGABLE_BINARY', 'EMBEDDED_SECRET_MATERIAL', 'OVERBROAD_ENTITLEMENT', 'OVERBROAD_ENTITLEMENT']
    assert all(h['status'] == 'discovered' for h in hyps)
    assert next(h for h in hyps if h['class'] == 'EMBEDDED_SECRET_MATERIAL')['severity'] == 'medium'


def test_provisioning_and_file_sharing_candidates():
    hyps, _ = derive({
        'provisioning': ('E1', _res({'items': [{'path': 'embedded.mobileprovision', 'get_task_allow': True,
                        'provisions_all_devices': False, 'provisioned_device_count': 3,
                        'keychain_access_groups': ['T.*']}]})),
        'ios_info_plist': ('E2', _res({'file_sharing_enabled': True})),
    })
    classes = sorted(h['class'] for h in hyps)
    assert classes == ['DEBUGGABLE_BINARY', 'DEV_PROVISIONING_PROFILE', 'FILE_SHARING_ENABLED', 'OVERBROAD_ENTITLEMENT']
    assert all(h['status'] == 'discovered' for h in hyps)
