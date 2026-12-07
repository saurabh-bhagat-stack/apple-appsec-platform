from __future__ import annotations
import json,subprocess,shutil,tempfile,os
from pathlib import Path
from backend.app.engine import ToolResult

def ssh(host,user,command,timeout=60):
    if not shutil.which('ssh'):return None,'ssh unavailable'
    p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8',f'{user}@{host}',command],capture_output=True,text=True,timeout=timeout)
    return p,None

def locate_ios_containers(host:str,user:str,bundle_id:str)->ToolResult:
    cmd=f'''for m in /private/var/mobile/Containers/Data/Application/*/.com.apple.mobile_container_manager.metadata.plist; do grep -a -q {bundle_id!r} "$m" 2>/dev/null && dirname "$m"; done; find /private/var/containers/Bundle/Application -maxdepth 2 -type d -name '*.app' -print 2>/dev/null'''
    try:
        p,e=ssh(host,user,cmd,90)
        if e:return ToolResult(status='blocked',limitations=[e])
        return ToolResult(status='ok' if p.returncode==0 else 'error',facts={'stdout':p.stdout,'stderr':p.stderr,'returncode':p.returncode},limitations=['Bundle app list requires local correlation with Info.plist bundle ID'])
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def filesystem_snapshot(host:str,user:str,container_path:str,out:Path)->ToolResult:
    cmd=f'''find {container_path!r} -type f -exec stat -f '%N|%z|%Sp|%Su|%Sg|%m' {{}} \\; 2>/dev/null'''
    try:
        p,e=ssh(host,user,cmd,180)
        if e:return ToolResult(status='blocked',limitations=[e])
        out.write_text(p.stdout);return ToolResult(status='ok' if p.returncode==0 else 'error',facts={'file_count':len(p.stdout.splitlines())},artifacts=[str(out)])
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def compare_manifests(a:Path,b:Path)->ToolResult:
    def load(p):
        d={}
        for line in p.read_text(errors='ignore').splitlines():
            q=line.split('|'); d[q[0]]=q[1:] if q else []
        return d
    A,B=load(a),load(b);return ToolResult(facts={'added':sorted(set(B)-set(A)),'removed':sorted(set(A)-set(B)),'changed':sorted(k for k in set(A)&set(B) if A[k]!=B[k])})
