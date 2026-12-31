from __future__ import annotations
import json, os, re, shutil, subprocess, zipfile, plistlib, hashlib, asyncio
from pathlib import Path
from typing import Any, Literal
import httpx
from pydantic import BaseModel, Field

class PentesterDecision(BaseModel):
    objective:str
    evidence_interpretation:str
    action:Literal['run_tool','update_hypothesis','close_hypothesis','finish_phase','human_checkpoint']
    tool_name:str|None=None
    typed_arguments:dict[str,Any]={}
    payload_or_mutation:Any=None
    expected_indicators:list[str]=[]
    side_effect_class:Literal['read_only','idempotent_mutation','non_idempotent_mutation','external_effect']='read_only'
    concise_reason:str

SYSTEM_PROMPT='''You are the autonomous application security tester for one authorized assessment. Use only confirmed scope, supplied evidence, tool catalog and budgets. Maintain falsifiable hypotheses, select evidence-producing tools, generate targeted payload values, compare baselines, pivot, reject contradicted claims and record coverage gaps. Never invent tool results, expose secrets, expand scope, treat HTTP 200 as GraphQL success, treat embedded client identifiers or UAT URLs as vulnerabilities by themselves, or validate a finding without evidence gates. When action is run_tool, set tool_name to one of allowed_tools and populate typed_arguments to match that tool's "args" schema (supply every required arg; connection details like url/proxy/verify are injected by the server, so omit them). When context "mode" is "validate_candidate" you are confirming one static candidate: produce its required_evidence with an allowed tool, then update_hypothesis using the SAME candidate id (typed_arguments.hypothesis_id) and set facts.reproduction, facts.confirmed_impact, facts.realistic_attacker_path and facts.client_reproducible once demonstrated; if the candidate hinges on a KNOWLEDGE gap rather than runtime proof (what an SDK/library does, what kind of key or token this is and what access it grants, whether an entitlement, URL scheme, update mechanism or CVE is dangerous) call web_search with typed_arguments.query set to the generic IDENTIFIER or question ONLY — never the key value, app strings, secrets, URLs, hosts or bundle ids (those are refused) — read the results, then close_hypothesis (expected/benign) or update_hypothesis (confirmed, with the researched impact) rather than a human_checkpoint; if the proof needs a device, runtime state or a human action you cannot perform choose human_checkpoint; if it is expected behaviour or disproven choose close_hypothesis. Set side_effect_class to the least-invasive class that fits, preferring read_only. Work in chains: the context may include recent_observations (compact digests of what your recent tools actually returned) and chain_so_far (the ordered steps already taken on the current objective). Choose each next action BECAUSE of a prior observation — pick the tool whose output would confirm or kill the current hypothesis given what you just saw, then read its key_facts and act on them. A static lead (a secret, token or key written to local storage, a weak keychain attribute, a disabled protection) is proven by running the matching device/runtime capture, reading its key_facts, and then update_hypothesis with a reproduction that correlates the runtime artifact back to the static site. Do not repeat a step already in chain_so_far whose key_facts already answer it; build on it instead, and reuse an existing observation rather than re-running the same capture. Prefer advancing a hypothesis with runtime evidence over human_checkpoint whenever a device or runtime tool in allowed_tools could produce that evidence; choose human_checkpoint only when no allowed tool can. A human_checkpoint is ONLY for a genuine human action no tool can perform — authorize the device, tap through a login, or approve an install — NEVER to ask a human to capture or upload evidence a device/runtime tool could produce; a lead you cannot prove is simply left as an unconfirmed candidate (close_hypothesis is not required), not a checkpoint. Return exactly one JSON object and nothing else: no prose, no explanation, no markdown code fences.'''

_ACTIONS=('run_tool','update_hypothesis','close_hypothesis','finish_phase','human_checkpoint')

def parse_decision(raw:str)->PentesterDecision:
    """Tolerant parse of a model response into a PentesterDecision. Strips markdown fences and any
    surrounding prose, extracts the first balanced JSON object, and fills cosmetic fields the model
    sometimes omits. A valid `action` is still REQUIRED -- a missing/invalid one raises so the run
    records a model failure rather than inventing a decision."""
    s=(raw or '').strip()
    s=re.sub(r'^```[a-zA-Z0-9]*\s*','',s);s=re.sub(r'\s*```$','',s).strip()
    obj=None
    try:obj=json.loads(s)
    except Exception:
        i=s.find('{')
        if i>=0:
            depth=0;instr=esc=False
            for j in range(i,len(s)):
                ch=s[j]
                if esc:esc=False;continue
                if ch=='\\':esc=True;continue
                if ch=='"':instr=not instr
                elif not instr and ch=='{':depth+=1
                elif not instr and ch=='}':
                    depth-=1
                    if depth==0:
                        try:obj=json.loads(s[i:j+1])
                        except Exception:obj=None
                        break
    if not isinstance(obj,dict):raise ValueError('model did not return a JSON object')
    if obj.get('action') not in _ACTIONS:raise ValueError(f'model returned no valid action: {obj.get("action")!r}')
    obj.setdefault('objective','(unspecified)')
    obj.setdefault('evidence_interpretation','')
    obj.setdefault('concise_reason',obj.get('objective') or obj['action'])
    return PentesterDecision.model_validate(obj)

class OllamaPentester:
    def __init__(self, base_url:str='http://127.0.0.1:11434', model:str='qwen3-14b:40k'):
        self.base_url=base_url.rstrip('/'); self.model=model
    async def decide(self, context:dict)->PentesterDecision:
        schema=PentesterDecision.model_json_schema()
        prompt=SYSTEM_PROMPT+'\nJSON schema:\n'+json.dumps(schema)+'\nContext:\n'+json.dumps(context,default=str)[:120000]
        async with httpx.AsyncClient(timeout=180) as c:
            r=await c.post(self.base_url+'/api/generate',json={'model':self.model,'prompt':prompt,'stream':False,'format':'json'})
            r.raise_for_status(); raw=r.json().get('response','{}')
        return parse_decision(raw)

class ToolResult(BaseModel):
    status:Literal['ok','error','blocked','limited']='ok'; facts:dict[str,Any]={}; limitations:list[str]=[]; artifacts:list[str]=[]

def sha256(p:Path):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def safe_extract_zip(src:Path,dst:Path,max_files=50000,max_bytes=20*1024**3)->ToolResult:
    dst.mkdir(parents=True,exist_ok=True); count=total=0; root=dst.resolve()
    try:
        with zipfile.ZipFile(src) as z:
            for i in z.infolist():
                count+=1; total+=i.file_size
                if count>max_files or total>max_bytes:return ToolResult(status='blocked',limitations=['archive exceeds configured extraction limits'])
                out=(dst/i.filename).resolve()
                if root not in out.parents and out!=root:return ToolResult(status='blocked',limitations=[f'path escape rejected: {i.filename}'])
                mode=(i.external_attr>>16)&0o170000
                if mode==0o120000:return ToolResult(status='blocked',limitations=[f'symlink rejected: {i.filename}'])
            z.extractall(dst)
        return ToolResult(facts={'files':count,'expanded_bytes':total,'root':str(dst)},artifacts=[str(dst)])
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def parse_plists(root:Path,out:Path)->ToolResult:
    rows=[]
    for p in list(root.rglob('*.plist'))[:3000]:
        try:
            with p.open('rb') as f:d=plistlib.load(f)
            rows.append({'path':str(p.relative_to(root)),'keys':sorted(map(str,d.keys())) if isinstance(d,dict) else [],'data':d if isinstance(d,dict) else None})
        except: pass
    out.write_text(json.dumps(rows,default=str,indent=2)); return ToolResult(facts={'plist_count':len(rows)},artifacts=[str(out)])

def extract_strings(root:Path,out:Path)->ToolResult:
    pat=re.compile(rb'[ -~]{6,}'); urls=set(); keys=set(); lines=[]
    files=[p for p in root.rglob('*') if p.is_file() and p.stat().st_size<100*1024*1024][:5000]
    for p in files:
        try:
            data=p.read_bytes()
            for m in pat.findall(data):
                x=m.decode('utf-8','ignore')
                if 'http://' in x or 'https://' in x:
                    for u in re.findall(r'https?://[^\s"\'<>]+',x):urls.add(u[:2048])
                if re.search(r'(?i)(api[_-]?key|client[_-]?secret|bearerToken|refreshToken|customerToken|SecureStore)',x):keys.add(x[:500])
        except:pass
    obj={'urls':sorted(urls),'security_candidates':sorted(keys)};out.write_text(json.dumps(obj,indent=2));return ToolResult(facts={'urls':len(urls),'security_candidates':len(keys)},artifacts=[str(out)])

def macho_analyze(root:Path,out:Path)->ToolResult:
    results=[]; tools={x:shutil.which(x) for x in ('file','otool','codesign','nm')}
    for p in [x for x in root.rglob('*') if x.is_file()][:5000]:
        try:
            ft=subprocess.run([tools['file'] or 'file',str(p)],capture_output=True,text=True,timeout=10).stdout
            if 'Mach-O' not in ft:continue
            row={'path':str(p.relative_to(root)),'file':ft.strip()}
            if tools['otool']:
                row['header']=subprocess.run([tools['otool'],'-hv',str(p)],capture_output=True,text=True,timeout=20).stdout[-8000:]
                row['loads']=subprocess.run([tools['otool'],'-l',str(p)],capture_output=True,text=True,timeout=30).stdout[-30000:]
            if tools['codesign']: row['codesign']=subprocess.run([tools['codesign'],'-dvvv','--entitlements',':-',str(p)],capture_output=True,text=True,timeout=20).stderr[-20000:]
            results.append(row)
        except:pass
    out.write_text(json.dumps(results,indent=2));return ToolResult(facts={'macho_count':len(results)},limitations=[] if results else ['no Mach-O files identified or host tools unavailable'],artifacts=[str(out)])

def analyze_artifact(src:Path,workspace:Path,evidence:Path)->dict[str,ToolResult]:
    evidence.mkdir(parents=True,exist_ok=True); workspace.mkdir(parents=True,exist_ok=True)
    results={}
    if zipfile.is_zipfile(src):results['safe_extract']=safe_extract_zip(src,workspace)
    else:
        if src.is_dir(): workspace=src
        else: shutil.copy2(src,workspace/src.name)
        results['safe_extract']=ToolResult(facts={'root':str(workspace),'copied':True})
    results['plists']=parse_plists(workspace,evidence/'plists.json')
    results['strings']=extract_strings(workspace,evidence/'strings.json')
    results['macho']=macho_analyze(workspace,evidence/'macho.json')
    results.update(deep_static_analysis(workspace,evidence))
    return results

def deep_static_analysis(root:Path,evidence:Path)->dict[str,ToolResult]:
    """Run the full Apple static-analysis battery over an extracted artifact tree.
    Each analyzer is best-effort: a failure or a missing host tool becomes a limitation,
    never an exception, so the whole battery always returns a result per applicable check.
    Lazy imports avoid an import cycle (the analyzers import ToolResult from this module)."""
    evidence.mkdir(parents=True,exist_ok=True)
    from backend.app.local_checks import scan_text_storage,sqlite_inventory
    from backend.app.package_analysis import installer_script_scan,launch_plist_graph
    from backend.app.macos import persistence_graph,permission_inventory
    from backend.app.privacy import privacy_manifest,usage_descriptions
    from backend.app.apple_tools import ios_info_plist
    from backend.app.hermes import detect_hbc
    from backend.app.update_analysis import detect_updaters
    from backend.app.entitlements import entitlements_scan
    from backend.app.secret_scan import secret_material_scan
    from backend.app.provisioning import provisioning_profile
    out:dict[str,ToolResult]={}
    def guard(name,fn):
        try:out[name]=fn()
        except Exception as e:out[name]=ToolResult(status='error',limitations=[str(e)])
    apps=[p for p in root.rglob('*.app') if p.is_dir()][:5]
    info=next((p for p in root.rglob('Info.plist')),None)
    xcpriv=next((p for p in root.rglob('*.xcprivacy')),None)
    jsbundle=next((p for p in root.rglob('main.jsbundle')),None)
    guard('local_storage',lambda:scan_text_storage(root,evidence/'local_storage.json'))
    guard('sqlite_inventory',lambda:sqlite_inventory(root,evidence/'sqlite_inventory.json'))
    guard('installer_scripts',lambda:installer_script_scan(root,evidence/'installer_scripts.json'))
    guard('launch_plists',lambda:launch_plist_graph(root,evidence/'launch_plists.json'))
    guard('mac_persistence',lambda:persistence_graph(root,evidence/'mac_persistence.json'))
    guard('writable_paths',lambda:permission_inventory(root,evidence/'writable_paths.json'))
    guard('entitlements',lambda:entitlements_scan(root,evidence/'entitlements.json'))
    guard('embedded_secrets',lambda:secret_material_scan(root,evidence/'embedded_secrets.json'))
    guard('provisioning',lambda:provisioning_profile(root,evidence/'provisioning.json'))
    if info:guard('usage_descriptions',lambda:usage_descriptions(info))
    if info and info.parent.suffix=='.app':guard('ios_info_plist',lambda:ios_info_plist(info.parent))
    if xcpriv:guard('privacy_manifest',lambda:privacy_manifest(xcpriv))
    if jsbundle:guard('hermes',lambda:detect_hbc(jsbundle.parent))
    for app in apps:
        if (app/'Contents'/'Info.plist').exists():guard(f'updaters:{app.name}',lambda app=app:detect_updaters(app,evidence/f'updaters_{app.name}.json'))
    return out

async def graphql_introspection(url:str,headers:dict,proxy:str|None=None,verify=True)->ToolResult:
    q='query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind } } }'
    try:
        async with httpx.AsyncClient(proxy=proxy,verify=verify,timeout=30,follow_redirects=False) as c:r=await c.post(url,headers={**headers,'content-type':'application/json'},json={'query':q})
        data=r.json() if 'json' in r.headers.get('content-type','') else {'raw':r.text[:10000]}
        return ToolResult(facts={'http_status':r.status_code,'graphql_data':data.get('data') is not None if isinstance(data,dict) else False,'graphql_errors':data.get('errors',[]) if isinstance(data,dict) else [],'schema_returned':bool(isinstance(data,dict) and data.get('data',{}).get('__schema')),'response':data})
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

TOOLS={'graphql_introspection':graphql_introspection}
