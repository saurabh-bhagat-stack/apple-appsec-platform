import json
from backend.app.importers import import_har,import_postman,import_openapi

def test_har(tmp_path):
 p=tmp_path/'x.har';p.write_text(json.dumps({'log':{'entries':[{'request':{'method':'GET','url':'https://x/a','headers':[]}}]}}));assert import_har(p).facts['request_count']==1

def test_postman(tmp_path):
 p=tmp_path/'p.json';p.write_text(json.dumps({'item':[{'name':'x','request':{'method':'GET','url':{'raw':'https://x'}}}]}));assert import_postman(p).facts['request_count']==1

def test_openapi(tmp_path):
 p=tmp_path/'o.json';p.write_text(json.dumps({'servers':[{'url':'https://x'}],'paths':{'/a':{'get':{'operationId':'a'}}}}));assert import_openapi(p).facts['operation_count']==1
