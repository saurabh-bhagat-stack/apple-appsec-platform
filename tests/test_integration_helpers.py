from backend.app.ios_runtime import keychain_copy_commands,validate_keychain_set
from backend.app.hermes_cache import register_toolchain,resolve

def test_keychain_set(tmp_path):
 d=tmp_path/'kc';d.mkdir();(d/'keychain-2.db').write_bytes(b'x');assert validate_keychain_set(d).status=='ok';(d/'keychain-2.db-wal').write_bytes(b'x');assert validate_keychain_set(d).status=='blocked';(d/'keychain-2.db-shm').write_bytes(b'x');assert validate_keychain_set(d).status=='ok'
def test_keychain_commands(): assert any('keychain-2.db' in x for x in keychain_copy_commands())
def test_hermes_cache(tmp_path):
 b=tmp_path/'hbcdump';b.write_text('x');b.chmod(0o755);r=register_toolchain(tmp_path/'cache',98,b,'ref');assert r.status=='ok';assert resolve(tmp_path/'cache',98).status=='ok';p=tmp_path/'cache/hbc-98/hbcdump';p.write_text('bad');assert resolve(tmp_path/'cache',98).status=='blocked'
