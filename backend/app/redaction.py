from __future__ import annotations
import re,json
HEADER_PAT=re.compile(r'(?im)^(authorization|cookie|set-cookie|x-api-key|proxy-authorization):\s*(.+)$')
JWT=re.compile(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
KEYVAL=re.compile(r'(?i)("?(?:password|access_token|refresh_token|client_secret|api_key|sessionid)"?\s*[:=]\s*)["\']?([^\s,"\']+)')
def redact_text(s:str)->str:
    s=HEADER_PAT.sub(lambda m:f'{m.group(1)}: [REDACTED]',s)
    s=JWT.sub('[REDACTED-JWT]',s)
    s=KEYVAL.sub(lambda m:m.group(1)+'[REDACTED]',s)
    return s
