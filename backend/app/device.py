from __future__ import annotations
import base64,hashlib,json,re,shlex,subprocess,shutil,tempfile,os
from pathlib import Path
from backend.app.engine import ToolResult

# default sensitive keywords scanned for in app-storage files (read-only evidence capture)
SENSITIVE_DEFAULT=['token','secret','password','passwd','pwd','session','auth','cookie','api_key','apikey','authorization','bearer','jwt','refresh','client_secret','email','phone','ssn','card','cvv']
# redact long opaque values (keys/tokens) in sample context so evidence proves presence without dumping the secret
_REDACT=re.compile(r'[A-Za-z0-9_\-+/=.]{12,}')

def ssh(host,user,command,timeout=60):
    if not shutil.which('ssh'):return None,'ssh unavailable'
    p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8',f'{user}@{host}',command],capture_output=True,text=True,timeout=timeout)
    return p,None

def ssh_password_exec(host,user,password,command,timeout=12,port=22):
    """Run a command on the device over SSH with PASSWORD auth (jailbroken-device creds), keeping the
    secret off argv (paramiko, not sshpass). Returns (stdout, returncode, err). err set on failure."""
    try:
        import paramiko
    except Exception:
        return '',None,'paramiko not installed (needed for password SSH)'
    cli=paramiko.SSHClient();cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        cli.connect(host,port=port,username=user,password=password,timeout=timeout,allow_agent=False,look_for_keys=False,banner_timeout=timeout,auth_timeout=timeout)
        _,out,errs=cli.exec_command(command,timeout=timeout)
        so=out.read().decode('utf-8','replace');se=errs.read().decode('utf-8','replace');rc=out.channel.recv_exit_status()
        return so,(rc if not se or so else rc),(se if rc!=0 and not so else '')
    except Exception as e:
        return '',None,str(e)
    finally:
        try:cli.close()
        except Exception:pass

def _dev_exec(host,user,command,password=None,port=22,timeout=60):
    """Run a command on the device and return (stdout, stderr, returncode). Password auth via paramiko
    when a password is supplied (jailbroken rootless default); otherwise key-based BatchMode ssh."""
    if password:
        so,rc,err=ssh_password_exec(host,user,password,command,timeout=timeout,port=port)
        ok=(rc in (0,None)) and not err
        return so,(err or ''),(0 if ok else (rc if rc is not None else 1))
    p,e=ssh(host,user,command,timeout)
    if e:return '',e,1
    return p.stdout,p.stderr,p.returncode

def locate_data_container(host,user,bundle_id,password=None,port=22,_exec=None):
    """Return (data_container_path or None, stderr): the on-device Data container for bundle_id."""
    ex=_exec or _dev_exec
    cmd=(f'for m in /private/var/mobile/Containers/Data/Application/*/'
         f'.com.apple.mobile_container_manager.metadata.plist; do '
         f'grep -a -q {shlex.quote(bundle_id)} "$m" 2>/dev/null && dirname "$m" && break; done')
    so,se,rc=ex(host,user,cmd,password,port,60)
    line=next((l.strip() for l in (so or '').splitlines() if l.strip()),None)
    return line,se

def locate_ios_containers(host,user,bundle_id,password=None,port=22)->ToolResult:
    cont,se=locate_data_container(host,user,bundle_id,password,port)
    bundles,_,_=_dev_exec(host,user,"find /private/var/containers/Bundle/Application -maxdepth 2 -type d -name '*.app' 2>/dev/null",password,port,90)
    if cont is None and not (bundles or '').strip():
        return ToolResult(status='blocked',facts={'bundle_id':bundle_id},limitations=[se or 'no container found for bundle id'])
    return ToolResult(status='ok',facts={'bundle_id':bundle_id,'data_container':cont,'app_bundles':[b for b in (bundles or '').splitlines() if b.strip()][:50]})

def filesystem_snapshot(host,user,container_path,out,password=None,port=22)->ToolResult:
    cmd=f'''find {shlex.quote(container_path)} -type f -exec stat -f '%N|%z|%Sp|%Su|%Sg|%m' {{}} \\; 2>/dev/null'''
    so,se,rc=_dev_exec(host,user,cmd,password,port,180)
    if rc!=0 and not so:return ToolResult(status='blocked' if se else 'error',limitations=[se or 'snapshot failed'])
    Path(out).write_text(so or '');return ToolResult(status='ok' if rc==0 else 'error',facts={'file_count':len((so or '').splitlines()),'container_path':container_path},artifacts=[str(out)])

def _scan_text(raw:bytes,patterns):
    """Return (hits {pattern:count}, samples [{pattern,context}]) with long opaque values redacted."""
    text=raw.decode('utf-8','ignore')
    hits={}
    for p in patterns:
        n=len(re.findall(re.escape(p),text,re.I))
        if n:hits[p]=n
    samples=[]
    for p in list(hits)[:5]:
        i=text.lower().find(p.lower())
        if i>=0:
            ctx=text[max(0,i-16):i+len(p)+16]
            samples.append({'pattern':p,'context':_REDACT.sub('<REDACTED>',ctx).replace('\n',' ')})
    return hits,samples

def read_storage_item(host,user,bundle_id,rel_path,out,patterns=None,password=None,port=22,max_bytes=131072,_exec=None)->ToolResult:
    """Read ONE file (relative to the app Data container) and report whether sensitive patterns appear in
    plaintext. Read-only. rel_path is the only model-supplied arg; device/credentials are server-owned."""
    ex=_exec or _dev_exec
    pats=patterns or SENSITIVE_DEFAULT
    cont,se=locate_data_container(host,user,bundle_id,password,port,_exec=ex)
    if not cont:return ToolResult(status='blocked',facts={'bundle_id':bundle_id},limitations=[se or f'Data container for {bundle_id} not found'])
    full=cont.rstrip('/')+'/'+str(rel_path).lstrip('/')
    meta,_,_=ex(host,user,f'/usr/bin/stat -f "%z|%Sp|%Su" {shlex.quote(full)} 2>/dev/null',password,port,30)
    b64,se2,rc2=ex(host,user,f'head -c {int(max_bytes)} {shlex.quote(full)} 2>/dev/null | base64',password,port,60)
    try:raw=base64.b64decode(b64) if (b64 or '').strip() else b''
    except Exception:raw=b''
    if not raw:return ToolResult(status='blocked',facts={'container':cont,'path':full,'meta':(meta or '').strip()},limitations=['file not readable or empty over SSH'])
    hits,samples=_scan_text(raw,pats)
    obj={'bundle_id':bundle_id,'container':cont,'path':full,'meta':(meta or '').strip(),'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'readable':True,'matched_patterns':hits,'samples':samples,'data_protection_note':'POSIX-readable on the jailbroken device; NSFileProtection class not queried over SSH'}
    Path(out).write_text(json.dumps(obj,indent=2,default=str))
    return ToolResult(status='ok',facts={k:obj[k] for k in ('bundle_id','container','path','size','sha256','matched_patterns','readable','data_protection_note')},artifacts=[str(out)],limitations=[] if hits else ['no configured sensitive patterns matched in the readable content'])

def storage_inventory(host,user,bundle_id,out,patterns=None,password=None,port=22,max_files=400,max_scan=120,max_bytes=262144,_exec=None)->ToolResult:
    """Enumerate the app Data container and scan readable files for sensitive patterns. This is the primary
    'confirm sensitive data readable from app storage' capture: it proves which real at-rest files hold
    plaintext secrets, with redacted context. Read-only; device/credentials are server-owned."""
    ex=_exec or _dev_exec
    pats=patterns or SENSITIVE_DEFAULT
    cont,se=locate_data_container(host,user,bundle_id,password,port,_exec=ex)
    if not cont:return ToolResult(status='blocked',facts={'bundle_id':bundle_id},limitations=[se or f'Data container for {bundle_id} not found'])
    listing,_,_=ex(host,user,f"find {shlex.quote(cont)} -type f -size -2M 2>/dev/null | head -n {int(max_files)}",password,port,120)
    files=[l.strip() for l in (listing or '').splitlines() if l.strip()]
    pref=[f for f in files if re.search(r'\.(plist|sqlite3?|db|json|xml|txt|log|dat|cache|realm|archive)$',f,re.I)]
    scan=(pref+[f for f in files if f not in pref])[:max_scan]
    matched=[]
    for f in scan:
        b64,_,_=ex(host,user,f'head -c {int(max_bytes)} {shlex.quote(f)} 2>/dev/null | base64',password,port,30)
        try:raw=base64.b64decode(b64) if (b64 or '').strip() else b''
        except Exception:raw=b''
        if not raw:continue
        hits,samples=_scan_text(raw,pats)
        if hits:matched.append({'path':f,'rel':f[len(cont):].lstrip('/'),'matched_patterns':hits,'samples':samples,'size':len(raw)})
    obj={'bundle_id':bundle_id,'container':cont,'file_count':len(files),'scanned':len(scan),'matched_files':matched,'data_protection_note':'files are POSIX-readable on the jailbroken device; NSFileProtection class not queried over SSH'}
    Path(out).write_text(json.dumps(obj,indent=2,default=str))
    return ToolResult(status='ok',facts={'bundle_id':bundle_id,'container':cont,'file_count':len(files),'scanned':len(scan),'matched_files':[{'rel':m['rel'],'matched_patterns':m['matched_patterns']} for m in matched],'data_protection_note':obj['data_protection_note']},artifacts=[str(out)],limitations=[] if matched else ['no sensitive patterns found in readable app-storage files'])

def compare_manifests(a:Path,b:Path)->ToolResult:
    def load(p):
        d={}
        for line in Path(p).read_text(errors='ignore').splitlines():
            q=line.split('|'); d[q[0]]=q[1:] if q else []
        return d
    A,B=load(a),load(b);return ToolResult(facts={'added':sorted(set(B)-set(A)),'removed':sorted(set(A)-set(B)),'changed':sorted(k for k in set(A)&set(B) if A[k]!=B[k])})
