import tempfile, json, plistlib
from pathlib import Path
from backend.app.entitlements import entitlements_scan
from backend.app.secret_scan import secret_material_scan
from backend.app.provisioning import provisioning_profile


def test_entitlements_scan_reads_wildcards():
    root = Path(tempfile.mkdtemp())
    (root / 'Demo.app').mkdir()
    (root / 'Demo.app' / 'Demo.entitlements').write_bytes(plistlib.dumps({
        'keychain-access-groups': ['TEAMID.*'], 'get-task-allow': True, 'aps-environment': 'production'}))
    res = entitlements_scan(root, root / 'out.json')
    assert res.facts['entitlement_files'] == 1
    ent = res.facts['items'][0]['entitlements']
    assert ent['keychain-access-groups'] == ['TEAMID.*'] and ent['get-task-allow'] is True


def test_secret_material_scan_detects_high_signal_keys():
    root = Path(tempfile.mkdtemp())
    (root / 'config.json').write_text(json.dumps({'k': 'AKIAABCDEFGHIJKLMNOP', 'note': 'prod'}))
    (root / 'logo.png').write_bytes(b'\x89PNG binary AKIAIGNOREDININMAGE')  # skipped by suffix
    res = secret_material_scan(root, root / 'out.json')
    paths = {i['path']: i['kinds'] for i in res.facts['items']}
    assert 'config.json' in paths and 'aws_access_key_id' in paths['config.json']
    assert 'logo.png' not in paths


def test_provisioning_profile_parses_embedded_plist():
    import plistlib
    root = Path(tempfile.mkdtemp())
    (root / 'Payload' / 'Demo.app').mkdir(parents=True)
    plist = plistlib.dumps({'Name': 'Demo Dev', 'ProvisionsAllDevices': False,
                            'ProvisionedDevices': ['dev1', 'dev2'], 'Entitlements': {'get-task-allow': True,
                            'keychain-access-groups': ['TEAMID.*']}})
    # wrap the plist in CMS-like noise, as a real embedded.mobileprovision does
    blob = b'\x30\x82\x00\x00DER-NOISE' + plist + b'TRAILING-SIG'
    (root / 'Payload' / 'Demo.app' / 'embedded.mobileprovision').write_bytes(blob)
    res = provisioning_profile(root, root / 'out.json')
    assert res.facts['profiles'] == 1
    it = res.facts['items'][0]
    assert it['get_task_allow'] is True and it['provisioned_device_count'] == 2 and it['provisions_all_devices'] is False
