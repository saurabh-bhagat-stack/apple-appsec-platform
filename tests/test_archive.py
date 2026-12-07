from backend.app.archive import export_assessment

def test_export_excludes_raw(tmp_path):
 d=tmp_path/'assessments'/'A';(d/'evidence/raw').mkdir(parents=True);(d/'evidence/raw/x').write_text('secret');(d/'report').write_text('ok')
 r=export_assessment(tmp_path,'A',tmp_path/'a.zip',False);assert r.status=='ok'
 import zipfile
 with zipfile.ZipFile(tmp_path/'a.zip') as z: assert 'evidence/raw/x' not in z.namelist() and 'report' in z.namelist()
