from __future__ import annotations
import shlex

def to_curl(method:str,url:str,headers:dict[str,str],body:str|None=None,redact=True)->str:
    parts=['curl','-i','-sS','-X',method.upper(),url]
    for k,v in headers.items():
        if redact and k.lower() in {'authorization','cookie','set-cookie','x-api-key','proxy-authorization'}:v='[REDACTED]'
        parts += ['-H',f'{k}: {v}']
    if body is not None:parts += ['--data-binary',body]
    return ' '.join(shlex.quote(x) for x in parts)
