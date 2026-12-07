from backend.app.curl_export import to_curl
from backend.app.hypothesis_rules import classify_observation
from backend.app.findings import correlate_hypotheses
from backend.app.snapshots import snapshot_tree,diff_snapshots

def test_curl_redacted():
 x=to_curl('POST','https://x',{'Authorization':'Bearer secret'},'{}');assert 'secret' not in x and 'REDACTED' in x

def test_context_rules():
 assert classify_observation({'type':'ENDPOINT','value':'https://uat.example'})['status']=='expected_behavior'
 assert classify_observation({'type':'MACHO_CRYPTID_ZERO','value':'0','source':'installed_jailbroken_device'})['status']=='rejected'

def test_correlate_only_validated():
 x=correlate_hypotheses([{'id':'H1','class':'X','status':'validated','claim':'c','evidence_ids':['E1']},{'id':'H2','class':'Y','status':'needs_work'}]);assert len(x)==1

def test_tree_diff(tmp_path):
 d=tmp_path/'d';d.mkdir();(d/'a').write_text('1');snapshot_tree(d,tmp_path/'s1.json');(d/'a').write_text('2');(d/'b').write_text('x');snapshot_tree(d,tmp_path/'s2.json');r=diff_snapshots(tmp_path/'s1.json',tmp_path/'s2.json');assert r.facts['added'];assert r.facts['changed']
