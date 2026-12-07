import pytest,asyncio,sqlite3
from backend.app.state_machine import validate_state
from backend.app.local_checks import scan_text_storage,sqlite_inventory
from backend.app.tool_executor import invoke,ExecutionError

def test_states():
 assert validate_state('ios','S2')['description']=='authenticated'
 with pytest.raises(ValueError):validate_state('ios','M2')
def test_storage_scan(tmp_path):
 (tmp_path/'x.txt').write_text('customerToken=abc');r=scan_text_storage(tmp_path,tmp_path/'o.json');assert r.facts['candidate_files']==1
def test_sqlite_inventory(tmp_path):
 p=tmp_path/'a.sqlite';c=sqlite3.connect(p);c.execute('create table users(id int)');c.close();r=sqlite_inventory(tmp_path,tmp_path/'o.json');assert r.facts['databases']==1
