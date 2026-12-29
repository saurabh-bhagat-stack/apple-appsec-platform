from __future__ import annotations
import hashlib,json
from typing import Any

def correlate_hypotheses(hypotheses:list[dict[str,Any]])->list[dict[str,Any]]:
    groups={}
    for h in hypotheses:
        key=(h.get('class','UNKNOWN'),h.get('target_id') or h.get('component') or 'application')
        groups.setdefault(key,[]).append(h)
    out=[]
    for (klass,component),items in groups.items():
        validated=[x for x in items if x.get('status')=='validated']
        if not validated:continue
        evidence=[]
        for x in validated:evidence.extend(x.get('evidence_ids') or [])
        fid='FND-'+hashlib.sha1(f'{klass}|{component}'.encode()).hexdigest()[:12]  # stable across re-runs so INSERT OR REPLACE dedups
        out.append({'id':fid,'class':klass,'component':component,'title':validated[0].get('title') or klass.replace('_',' ').title(),'severity':validated[0].get('severity','low'),'description':validated[0].get('description') or validated[0].get('claim',''),'evidence_ids':sorted(set(evidence)),'hypothesis_ids':[x.get('id') for x in validated]})
    return out

def severity_for(klass:str,impact:dict[str,Any])->tuple[str,str]:
    if impact.get('remote_code_execution') or impact.get('mass_sensitive_data'):return 'critical','Demonstrated remote code execution or broad sensitive-data compromise.'
    if impact.get('account_takeover') or impact.get('privilege_escalation'):return 'high','Demonstrated account takeover or privilege escalation.'
    if impact.get('cross_user_data') or impact.get('security_control_bypass'):return 'medium','Demonstrated cross-user exposure or security-control bypass.'
    if klass in {'GRAPHQL_INTROSPECTION','INFORMATION_DISCLOSURE'}:return 'low','Demonstrated disclosure with limited direct impact.'
    return 'informational','Observation or hardening issue without demonstrated exploit impact.'
