"""Device registration, on-device app enumeration, bundle selection, and bypass fall-through."""
from __future__ import annotations
from fastapi import APIRouter, HTTPException
from backend.app.schemas import DeviceReg, BundlePick, BypassReport
router = APIRouter()

@router.post('/api/assessments/{aid}/device')
def register_device(aid:str,x:DeviceReg):
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
    h=VAULT.put(x.password,'device-ssh')          # password kept ONLY as a vault handle; never persisted or echoed
    with conn() as c:c.execute('INSERT OR REPLACE INTO devices VALUES(?,?,?,?,?,?)',(aid,x.host,x.ssh_user,h,x.bundle_id,now()))
    return {'data':{'host':x.host,'ssh_user':x.ssh_user,'bundle_id':x.bundle_id,'registered':True}}

@router.get('/api/assessments/{aid}/device')
def get_device(aid:str):
    """Registered-device metadata for the UI (never the password — that lives only in the vault)."""
    with conn() as c:d=c.execute('SELECT host,ssh_user,bundle_id,created_at FROM devices WHERE assessment_id=?',(aid,)).fetchone()
    if not d:return {'data':{'registered':False}}
    return {'data':{'registered':True,'host':d['host'],'ssh_user':d['ssh_user'],'bundle_id':d['bundle_id'],'created_at':d['created_at']}}

@router.get('/api/assessments/{aid}/device/apps')
def device_apps(aid:str):
    """Installed apps on the connected device (frida-ps -Uia equivalent, via the Frida bindings) for the
    target picker. Uses the registered device session when present, else a plain USB device. Returns a
    friendly empty list + error (never a 500) when the device/frida is not reachable, so the UI can guide."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
    sess=_svc._device_session(aid) or DeviceSession(transport='usb')
    res=_svc.frida_enumerate_apps(RealFridaEngine(sess))
    if res.status!='ok':
        return {'data':{'apps':[],'count':0,'error':'; '.join(res.limitations) or 'could not list installed apps'}}
    apps=sorted(res.facts.get('apps',[]),key=lambda a:(a.get('name') or a.get('identifier') or '').lower())
    return {'data':{'apps':apps,'count':len(apps),'error':''}}

@router.put('/api/assessments/{aid}/device/bundle')
def set_device_bundle(aid:str,x:BundlePick):
    """Set just the target bundle id on the already-registered device (used by the app picker) without
    re-sending SSH creds. 404 when no device is registered yet — the picker then only fills the field."""
    b=(x.bundle_id or '').strip() or None
    with conn() as c:
        if not c.execute('SELECT 1 FROM devices WHERE assessment_id=?',(aid,)).fetchone():raise HTTPException(404,'no device registered')
        c.execute('UPDATE devices SET bundle_id=? WHERE assessment_id=?',(b,aid))
    emit(aid,'device.target',f'Target app set to {b}' if b else 'Target app cleared',{'bundle_id':b})
    return {'data':{'bundle_id':b}}

@router.post('/api/assessments/{aid}/bypass-failure')
def report_bypass_failure(aid:str,x:BypassReport):
    """Manually record a bypass failure (defense present) and fall to the mode below. The run loop does
    this automatically for the ssl_unpin/jb_bypass recipes; this endpoint also covers frida_attach."""
    with conn() as c:
        if not c.execute('SELECT 1 FROM assessments WHERE id=?',(aid,)).fetchone():raise HTTPException(404,'assessment not found')
        summ=apply_bypass_failure(aid,x.bypass,c)
    if summ:emit(aid,'bypass.fallthrough',f"{x.bypass}: "+(f"dropped to {summ['effective_mode']}" if summ['dropped'] else 'recorded'),summ)
    return {'data':summ}


# Domain helpers + the device/frida layer live in main (service layer); imported at the bottom so
# this module can be imported before main. `_svc` is the main module itself: service functions that
# tests monkeypatch (_device_session, frida_enumerate_apps) are called as `_svc.fn` so a patch on
# main is honored; stable primitives/classes are imported by name.
from backend.app import main as _svc   # noqa: E402
from backend.app.main import conn, now, emit, VAULT, DeviceSession, RealFridaEngine, apply_bypass_failure   # noqa: E402
