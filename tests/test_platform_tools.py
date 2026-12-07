from pathlib import Path
from backend.app.macos import persistence_graph,permission_inventory
from backend.app.device import compare_manifests

def test_persistence_graph(tmp_path):
    import plistlib
    p=tmp_path/'Library/LaunchAgents/x.plist';p.parent.mkdir(parents=True);p.write_bytes(plistlib.dumps({'Label':'x','Program':'/tmp/x','RunAtLoad':True}))
    r=persistence_graph(tmp_path,tmp_path/'out.json');assert r.facts['persistence_items']==1

def test_snapshot_compare(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';a.write_text('/a|1\n');b.write_text('/a|2\n/b|1\n');r=compare_manifests(a,b);assert '/b' in r.facts['added'];assert '/a' in r.facts['changed']

def test_permission_candidate_not_finding(tmp_path):
    p=tmp_path/'x';p.write_text('x');p.chmod(0o666);r=permission_inventory(tmp_path,tmp_path/'p.json');assert r.facts['writable_candidates']>=1;assert r.limitations
