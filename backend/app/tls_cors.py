from __future__ import annotations
import ssl,socket
from urllib.parse import urlparse
import httpx
from backend.app.engine import ToolResult

async def cors_check(url:str,proxy=None,verify=True)->ToolResult:
    try:
        async with httpx.AsyncClient(proxy=proxy,verify=verify,timeout=20,follow_redirects=False) as c:r=await c.options(url,headers={'Origin':'https://attacker.invalid','Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'authorization'})
        h={k.lower():v for k,v in r.headers.items()};return ToolResult(facts={'status':r.status_code,'allow_origin':h.get('access-control-allow-origin'),'allow_credentials':h.get('access-control-allow-credentials'),'allow_methods':h.get('access-control-allow-methods'),'potentially_credentialed_wildcard':h.get('access-control-allow-origin')=='*' and h.get('access-control-allow-credentials')=='true'})
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def tls_certificate(url:str)->ToolResult:
    try:
        z=urlparse(url);host=z.hostname;port=z.port or 443
        ctx=ssl.create_default_context()
        with socket.create_connection((host,port),timeout=10) as raw:
            with ctx.wrap_socket(raw,server_hostname=host) as s: cert=s.getpeercert();cipher=s.cipher();ver=s.version()
        return ToolResult(facts={'host':host,'port':port,'subject':cert.get('subject'),'issuer':cert.get('issuer'),'not_before':cert.get('notBefore'),'not_after':cert.get('notAfter'),'san':cert.get('subjectAltName'),'protocol':ver,'cipher':cipher})
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])
