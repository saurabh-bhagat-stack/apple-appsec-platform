from __future__ import annotations
import json, os, plistlib, shutil, subprocess, tarfile, tempfile
from pathlib import Path
from backend.app.engine import ToolResult

def run(cmd:list[str],timeout=120,cwd=None)->dict:
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout,cwd=cwd)
    return {'cmd':cmd,'returncode':p.returncode,'stdout':p.stdout[-200000:],'stderr':p.stderr[-200000:]}

def ios_info_plist(app:Path)->ToolResult:
    p=app/'Info.plist'
    if not p.exists():return ToolResult(status='error',limitations=['Info.plist missing'])
    try:
        d=plistlib.loads(p.read_bytes());return ToolResult(facts={'bundle_id':d.get('CFBundleIdentifier'),'display_name':d.get('CFBundleDisplayName'),'platforms':d.get('CFBundleSupportedPlatforms'),'url_types':d.get('CFBundleURLTypes'),'ats':d.get('NSAppTransportSecurity'),'file_sharing_enabled':d.get('UIFileSharingEnabled'),'minimum_os_version':d.get('MinimumOSVersion'),'query_schemes':d.get('LSApplicationQueriesSchemes'),'raw':d})
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def mac_pkg_expand(pkg:Path,out:Path)->ToolResult:
    tool=shutil.which('pkgutil')
    if not tool:return ToolResult(status='blocked',limitations=['pkgutil unavailable; run on macOS'])
    out.mkdir(parents=True,exist_ok=True);r=run([tool,'--expand-full',str(pkg),str(out)],600)
    return ToolResult(status='ok' if r['returncode']==0 else 'error',facts={'command':r,'root':str(out)},artifacts=[str(out)])

def mac_dmg_inventory(dmg:Path,mountpoint:Path)->ToolResult:
    tool=shutil.which('hdiutil')
    if not tool:return ToolResult(status='blocked',limitations=['hdiutil unavailable; run on macOS'])
    mountpoint.mkdir(parents=True,exist_ok=True)
    attach=run([tool,'attach','-nobrowse','-readonly','-mountpoint',str(mountpoint),str(dmg)],300)
    if attach['returncode']!=0:return ToolResult(status='error',facts={'attach':attach})
    try:
        files=[str(p.relative_to(mountpoint)) for p in mountpoint.rglob('*')][:10000]
        return ToolResult(facts={'attach':attach,'files':files,'mountpoint':str(mountpoint)})
    finally: run([tool,'detach',str(mountpoint)],120)

def device_ssh_profile(host:str,user:str='mobile')->ToolResult:
    ssh=shutil.which('ssh')
    if not ssh:return ToolResult(status='blocked',limitations=['ssh unavailable'])
    script='whoami; uname -a; command -v su || true; printf "\\nROOTFUL="; test -d /Applications && echo yes || echo no; printf "ROOTLESS="; test -d /var/jb && echo yes || echo no'
    r=run([ssh,'-o','BatchMode=yes','-o','ConnectTimeout=8',f'{user}@{host}',script],30)
    return ToolResult(status='ok' if r['returncode']==0 else 'error',facts=r,limitations=[] if r['returncode']==0 else ['password-based SSH requires interactive credential handling on target Mac'])
