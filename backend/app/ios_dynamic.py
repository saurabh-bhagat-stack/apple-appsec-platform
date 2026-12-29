"""iOS runtime tools (Phase 1). Each takes an injected Frida engine (so it is unit-testable with a stub)
and returns a ToolResult. Recipe scripts below are BASELINE TEMPLATES built from public OWASP MASTG /
Frida patterns — they are starting points the agent iterates and validates live on the device, not proven
one-shot bypasses (pinning/anti-debug are app-specific). Objection is an optional fallback engine."""
from __future__ import annotations
import json, shutil, subprocess
from backend.app.engine import ToolResult
from backend.app.frida_engine import FridaUnavailable

# --- baseline template scripts (validate/extend live; see module docstring) ---
SCRIPTS = {
    # Dump Keychain items at runtime by hooking SecItemCopyMatching (read-only).
    'keychain_dump': r'''
try {
  var SecItemCopyMatching = Module.findExportByName('Security','SecItemCopyMatching');
  if (SecItemCopyMatching) {
    Interceptor.attach(SecItemCopyMatching, { onLeave: function (r) { send({tool:'keychain_dump', note:'SecItemCopyMatching returned', status:r}); } });
    send({tool:'keychain_dump', note:'hook installed'});
  } else { send({tool:'keychain_dump', error:'SecItemCopyMatching not found'}); }
} catch (e) { send({tool:'keychain_dump', error:'' + e}); }
''',
    # Dump NSUserDefaults (read-only).
    'nsuserdefaults_dump': r'''
try {
  var d = ObjC.classes.NSUserDefaults.standardUserDefaults();
  var rep = d.dictionaryRepresentation();
  send({tool:'nsuserdefaults_dump', data: rep.toString()});
} catch (e) { send({tool:'nsuserdefaults_dump', error:'' + e}); }
''',
    # Baseline TLS-pinning bypass template (BoringSSL custom-verify + SecTrustEvaluate).
    'ssl_unpin': r'''
try {
  var f = Module.findExportByName('libboringssl.dylib','SSL_set_custom_verify') ||
          Module.findExportByName(null,'SSL_CTX_set_custom_verify');
  if (f) {
    var cb = new NativeCallback(function(ssl,out){ return 0; }, 'int', ['pointer','pointer']);
    Interceptor.replace(f, new NativeCallback(function(ssl,mode,c){ /* force OK */ }, 'void', ['pointer','int','pointer']));
    send({tool:'ssl_unpin', note:'custom_verify neutralised (template)'});
  } else { send({tool:'ssl_unpin', error:'pinning export not found; needs per-app tuning'}); }
} catch (e) { send({tool:'ssl_unpin', error:'' + e}); }
''',
    # Baseline jailbreak-detection bypass template (common path/url checks).
    'jb_bypass': r'''
try {
  var fm = ObjC.classes.NSFileManager.defaultManager();
  var paths = ['/Applications/Cydia.app','/private/var/lib/apt','/bin/bash','/usr/sbin/sshd','/var/jb'];
  Interceptor.attach(fm['- fileExistsAtPath:'].implementation, { onEnter: function (a) {
    try { var p = new ObjC.Object(a[2]).toString(); if (paths.some(function(x){return p.indexOf(x)>=0;})) this.spoof = true; } catch(e){}
  }, onLeave: function (r) { if (this.spoof) r.replace(0x0); } });
  send({tool:'jb_bypass', note:'fileExistsAtPath spoof installed (template)'});
} catch (e) { send({tool:'jb_bypass', error:'' + e}); }
''',
}


def _msgs_result(tool, msgs):
    sends = [m.get('payload') for m in msgs if m.get('type') == 'send']
    errors = [(m.get('description') or m) for m in msgs if m.get('type') == 'error']
    return ToolResult(facts={'tool': tool, 'messages': sends, 'script_errors': errors, 'count': len(msgs)},
                      status='ok' if not errors else 'error',
                      limitations=[] if not errors else ['script reported errors; recipe likely needs per-app tuning'])


def frida_enumerate_apps(engine) -> ToolResult:
    try:
        apps = engine.enumerate_apps()
    except FridaUnavailable as e:
        return ToolResult(status='blocked', limitations=[str(e)])
    return ToolResult(facts={'app_count': len(apps), 'apps': apps[:300]})


def frida_run_script(engine, target, script: str, spawn: bool = False) -> ToolResult:
    """Run an arbitrary instrumentation script against target (pid or bundle id)."""
    try:
        msgs = engine.run_script(target, script, spawn=spawn)
    except FridaUnavailable as e:
        return ToolResult(status='blocked', limitations=[str(e)])
    return _msgs_result('run_script', msgs)


def frida_recipe(engine, target, recipe: str, spawn: bool | None = None) -> ToolResult:
    """Run a named baseline recipe from SCRIPTS (keychain_dump, nsuserdefaults_dump, ssl_unpin, jb_bypass)."""
    if recipe not in SCRIPTS:
        return ToolResult(status='error', limitations=[f'unknown recipe {recipe}; have {sorted(SCRIPTS)}'])
    if spawn is None:
        spawn = recipe in ('ssl_unpin', 'jb_bypass')   # early hooks need spawn
    try:
        msgs = engine.run_script(target, SCRIPTS[recipe], spawn=spawn)
    except FridaUnavailable as e:
        return ToolResult(status='blocked', limitations=[str(e)])
    return _msgs_result(recipe, msgs)


# --- Objection optional fallback (approach C): used only if present on the host ---

def objection_available(which=shutil.which) -> bool:
    return bool(which('objection'))


def objection_run(args: list[str], runner=None, timeout=60) -> ToolResult:
    """Invoke the objection CLI (never copies its code). runner injectable for tests."""
    if not objection_available():
        return ToolResult(status='blocked', limitations=['objection not installed on host (optional fallback)'])
    run = runner or (lambda a: subprocess.run(['objection'] + a, capture_output=True, text=True, timeout=timeout))
    try:
        p = run(args)
        return ToolResult(facts={'returncode': p.returncode, 'stdout': (p.stdout or '')[:20000]},
                          status='ok' if p.returncode == 0 else 'error',
                          limitations=[] if p.returncode == 0 else [(p.stderr or '')[:2000]])
    except Exception as e:
        return ToolResult(status='error', limitations=[str(e)])
