from __future__ import annotations
import json
from urllib.parse import urlparse
from backend.app.engine import ToolResult

def import_har(path):
    obj=json.loads(path.read_text());entries=obj.get('log',{}).get('entries',[]);requests=[]
    for e in entries:
        r=e.get('request',{});url=r.get('url','');z=urlparse(url)
        headers={x.get('name',''):x.get('value','') for x in r.get('headers',[])}
        requests.append({'method':r.get('method'),'url':url,'host':z.hostname,'path':z.path,'headers':headers,'body':(r.get('postData') or {}).get('text','')})
    return ToolResult(facts={'request_count':len(requests),'requests':requests})

def import_postman(path):
    obj=json.loads(path.read_text());requests=[]
    def walk(items):
        for item in items:
            if 'item' in item:walk(item['item']);continue
            r=item.get('request',{});u=r.get('url',{});url=u if isinstance(u,str) else u.get('raw','')
            headers={x.get('key',''):x.get('value','') for x in r.get('header',[])}
            body=(r.get('body') or {}).get('raw','');requests.append({'name':item.get('name'),'method':r.get('method'),'url':url,'headers':headers,'body':body})
    walk(obj.get('item',[]));return ToolResult(facts={'request_count':len(requests),'requests':requests})

def import_openapi(path):
    obj=json.loads(path.read_text());servers=[x.get('url') for x in obj.get('servers',[])];ops=[]
    for p,item in obj.get('paths',{}).items():
        for method,spec in item.items():
            if method.lower() in {'get','post','put','patch','delete','options','head'}:ops.append({'path':p,'method':method.upper(),'operation_id':spec.get('operationId'),'parameters':[x.get('name') for x in spec.get('parameters',[])]})
    return ToolResult(facts={'servers':servers,'operations':ops,'operation_count':len(ops)})
