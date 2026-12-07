from __future__ import annotations
import re
from urllib.parse import urlsplit
from pydantic import BaseModel
from backend.app.secrets import VAULT

SECRET_HEADERS={'authorization','cookie','x-api-key','proxy-authorization'}
class RequestTemplate(BaseModel):
    method:str
    url:str
    headers:dict[str,str]
    body:str=''
    secret_handles:dict[str,str]={}

def parse_raw_http(raw:str,scheme='https')->RequestTemplate:
    head,_,body=raw.replace('\r\n','\n').partition('\n\n');lines=head.splitlines()
    if not lines:raise ValueError('empty request')
    first=lines[0].split()
    if len(first)<2:raise ValueError('invalid request line')
    method,path=first[0],first[1];headers={};handles={}
    for line in lines[1:]:
        if ':' not in line:continue
        k,v=line.split(':',1);k=k.strip();v=v.strip()
        if k.lower() in SECRET_HEADERS:
            h=VAULT.put(v,k.lower().replace('-','_'));handles[k]=h;headers[k]=f'{{{{{h}}}}}'
        else:headers[k]=v
    host=headers.get('Host') or headers.get('host')
    if path.startswith('http://') or path.startswith('https://'):url=path
    elif host:url=f'{scheme}://{host}{path}'
    else:raise ValueError('Host header missing')
    return RequestTemplate(method=method,url=url,headers=headers,body=body,secret_handles=handles)

def resolve_template(t:RequestTemplate)->RequestTemplate:
    headers=dict(t.headers)
    for k,h in t.secret_handles.items():headers[k]=VAULT.get(h)
    return RequestTemplate(method=t.method,url=t.url,headers=headers,body=t.body,secret_handles=t.secret_handles)
