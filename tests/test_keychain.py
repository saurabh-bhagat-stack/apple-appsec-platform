import sqlite3
from backend.app.keychain import inspect_snapshot

def test_keychain_metadata(tmp_path):
    db=tmp_path/'keychain-2.db';c=sqlite3.connect(db);c.execute('create table genp(rowid integer primary key, acct blob, svce blob, agrp text, pdmn text, tomb integer)');c.execute("insert into genp(acct,svce,agrp,pdmn,tomb) values('map.auth.bearerToken','svc','TEAM.app','ak',0)");c.commit();c.close()
    r=inspect_snapshot(db,tmp_path/'out.json',['map.auth']);assert r.status=='ok';assert r.facts['matched_rows']==1
