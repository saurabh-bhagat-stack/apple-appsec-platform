import os,tempfile
os.environ['APPLE_APPSEC_DATA']=tempfile.mkdtemp()
from fastapi.testclient import TestClient
from backend.app.main import app
c=TestClient(app)
def test_health():
    r=c.get('/api/system/health');assert r.status_code==200;assert r.json()['status']=='ok'
def test_assessment_flow():
    a=c.post('/api/assessments',json={'name':'Fixture','environment':'uat','model_name':'qwen3-14b:40k','transport':{'mode':'direct'}});assert a.status_code==200;aid=a.json()['data']['id']
    r=c.post(f'/api/assessments/{aid}/artifacts',files={'file':('fixture.json',b'{"url":"https://example.test/graphql"}','application/json')});assert r.status_code==200
    r=c.get(f'/api/assessments/{aid}/artifacts');assert len(r.json()['data'])==1
    r=c.get(f'/api/assessments/{aid}/targets');assert r.status_code==200
