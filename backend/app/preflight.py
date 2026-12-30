"""Phase 0 — environment readiness / preflight.

Design: all decision logic lives in PURE builders (`build_checks`) fed a dict of already-gathered
primitives, so every check is unit-testable with no device, no subprocess and no network. The IO that
collects those primitives (SSH to the device, `frida --version`, Ollama, mitm/Burp reachability) lives in
`gather_preflight` in main.py and is injected. Principle: never assume state — if something can't be
verified, say so with a concrete fix, and let the orchestrator refuse the phase that depends on it."""
from __future__ import annotations
from dataclasses import dataclass

OK, WARN, BLOCK = 'ok', 'warning', 'blocked'


@dataclass
class Check:
    key: str; label: str; status: str; detail: str = ''; fix: str = ''
    def to_dict(self): return {'key': self.key, 'label': self.label, 'status': self.status, 'detail': self.detail, 'fix': self.fix}


@dataclass
class HealAction:
    key: str; label: str; reason: str
    def to_dict(self): return {'key': self.key, 'label': self.label, 'reason': self.reason}


# ---------- pure check builders (status from primitives) ----------

def c_disk(free_gb, writable, data_dir, min_free_gb=2.0):
    if not writable:
        return Check('disk', 'Data dir writable & free space', BLOCK, f'{data_dir} not writable',
                     'Point APPLE_APPSEC_DATA at a writable path.')
    if free_gb is not None and free_gb < min_free_gb:
        return Check('disk', 'Data dir writable & free space', WARN, f'{free_gb:.1f} GB free at {data_dir}',
                     f'Runtime captures (snapshots, flows, keychain) can be large; <{min_free_gb} GB left.')
    return Check('disk', 'Data dir writable & free space', OK, f'{free_gb:.1f} GB free at {data_dir}' if free_gb is not None else 'writable')


def c_model_pulled(model, names):
    if names is None:
        return Check('model', 'Local model pulled', BLOCK, 'Ollama unreachable', 'Start Ollama (ollama serve).')
    base = model.split(':')[0]
    if model in names or any(n.split(':')[0] == base for n in names):
        return Check('model', 'Local model pulled', OK, f'{model} present')
    return Check('model', 'Local model pulled', BLOCK, f'{model} not among {len(names)} pulled models', f'ollama pull {model}')


def c_model_smoke(parsed_ok, err=''):
    if parsed_ok is None:
        return Check('model_smoke', 'Model follows decision contract', WARN, 'not run', 'Run once a model is available.')
    if parsed_ok:
        return Check('model_smoke', 'Model follows decision contract', OK, 'returned a parseable decision')
    return Check('model_smoke', 'Model follows decision contract', WARN, f'could not parse a decision: {err}',
                 'Use an instruction/JSON-capable model; very small models often fail the decision contract.')


def c_frida_host(version):
    if not version:
        return Check('frida_host', 'Frida host tools', BLOCK, 'frida CLI not found', 'Install frida-tools in the platform environment.')
    return Check('frida_host', 'Frida host tools', OK, f'frida {version}')


def c_device_ssh(registered, ok, who, err=''):
    if not registered:
        return Check('device_ssh', 'Device reachable & SSH auth', BLOCK, 'no device registered',
                     'Register the jailbroken device (host, SSH user, password) to enable on-device runtime.')
    if ok:
        return Check('device_ssh', 'Device reachable & SSH auth', OK, f'authenticated as {who}')
    return Check('device_ssh', 'Device reachable & SSH auth', BLOCK, err or 'unreachable / auth failed',
                 'Check the device is on the network or USB-forwarded (iproxy), the IP is right, OpenSSH is installed, and the credential is correct.')


def c_frida_device(device_version, host_version, reachable):
    if not reachable:
        return Check('frida_device', 'frida-server on device', BLOCK, 'device not reachable', 'Fix the device connection first.')
    if not device_version:
        return Check('frida_device', 'frida-server on device', BLOCK, 'frida-server not found/running on device',
                     'Install frida-server (Sileo/Cydia) matching the host Frida version and start it.')
    if host_version and device_version != host_version:
        return Check('frida_device', 'frida-server on device', BLOCK, f'device {device_version} != host {host_version}',
                     f'Frida requires an exact match — update frida-server to {host_version} or the host tools to {device_version}.')
    return Check('frida_device', 'frida-server on device', OK, f'frida-server {device_version} matches host')


def c_jailbreak(kind, prefix):
    if kind == 'unknown':
        return Check('jailbreak', 'Jailbreak type / path layout', WARN, 'could not determine rootful vs rootless',
                     'Runtime tools will assume standard paths; verify manually if they fail.')
    return Check('jailbreak', 'Jailbreak type / path layout', OK, f'{kind} (path prefix {prefix or "/"})')


def c_app_present(present, bundle, listable):
    if not bundle:
        return Check('app', 'Target app installed', WARN, 'no target bundle id set',
                     'Set the target bundle id when registering the device to verify the app is installed.')
    if not listable:
        return Check('app', 'Target app installed', BLOCK, 'could not list device apps', 'Fix the device/Frida connection first.')
    if present:
        return Check('app', 'Target app installed', OK, f'{bundle} present on device')
    return Check('app', 'Target app installed', BLOCK, f'{bundle} not installed on device',
                 'Install the target app on the device (static analysis of an uploaded build can still run).')


def c_mitm(installed, port, port_free):
    if not installed:
        return Check('mitm', 'mitmproxy available', BLOCK, 'mitmdump not found', 'Install mitmproxy (pip install mitmproxy).')
    if not port_free:
        return Check('mitm', 'mitmproxy available', WARN, f'port {port} busy', f'Free port {port} or configure another.')
    return Check('mitm', 'mitmproxy available', OK, f'mitmdump ready (port {port})')


def c_burp(reachable, endpoint):
    if reachable:
        return Check('burp', 'Burp Suite Pro (optional)', OK, f'reachable at {endpoint}')
    return Check('burp', 'Burp Suite Pro (optional)', WARN, f'not reachable at {endpoint}',
                 'Start Burp Suite Pro with the MCP extension if you want active scanning; mitmproxy covers capture meanwhile.')


def c_usb(idevice_ids):
    if idevice_ids is None:
        return Check('usb', 'USB device bridge (optional)', WARN, 'libimobiledevice not installed',
                     'Install libimobiledevice (idevice_id/iproxy) if the device is attached over USB.')
    if idevice_ids:
        return Check('usb', 'USB device bridge (optional)', OK, f'{len(idevice_ids)} device(s) over usbmuxd')
    return Check('usb', 'USB device bridge (optional)', WARN, 'no USB device detected',
                 'Fine if the device is on the network; otherwise connect USB and trust the host.')


# ---------- aggregation ----------

# host-critical: if any of these is blocked the agent cannot run at all.
HOST_CRITICAL = {'disk', 'model'}
# runtime-ready requires these ok; traffic-ready requires at least one traffic engine ok.
RUNTIME_KEYS = {'device_ssh', 'frida_host', 'frida_device', 'app'}
TRAFFIC_KEYS = {'mitm', 'burp'}


def _traffic_required(mode: str) -> bool:
    """Live traffic capture (proxy/MITM) is only needed for Full Live; On-Device runs without it.
    Unknown/empty mode keeps the strict (traffic-required) behaviour so nothing is silently relaxed."""
    return mode in ('', 'full_live')


def build_checks(p: dict, mode: str = '') -> dict:
    """p: gathered primitives (see gather_preflight). Returns {'level', 'checks':[...]}. Pure/testable.
    mode drives whether a traffic engine is required for FULL (only Full Live needs one)."""
    checks = [
        c_disk(p.get('free_gb'), p.get('writable', True), p.get('data_dir', '')),
        c_model_pulled(p.get('model', ''), p.get('ollama_models')),
        c_model_smoke(p.get('model_smoke'), p.get('model_smoke_err', '')),
        c_frida_host(p.get('frida_host')),
        c_device_ssh(p.get('device_registered', False), p.get('ssh_ok', False), p.get('device_who', ''), p.get('ssh_err', '')),
        c_frida_device(p.get('frida_device'), p.get('frida_host'), p.get('ssh_ok', False)),
        c_jailbreak(p.get('jb_kind', 'unknown'), p.get('jb_prefix', '')),
        c_app_present(p.get('app_present'), p.get('bundle', ''), p.get('app_listable', False)),
        c_mitm(p.get('mitm_installed', False), p.get('mitm_port'), p.get('mitm_port_free', True)),
        c_burp(p.get('burp_reachable', False), p.get('burp_endpoint', '')),
        c_usb(p.get('usb_ids')),
    ]
    by = {c.key: c for c in checks}
    level = 'FULL'
    if any(by[k].status == BLOCK for k in HOST_CRITICAL if k in by):
        level = 'BLOCKED'
    else:
        runtime_ready = all(by[k].status == OK for k in RUNTIME_KEYS if k in by)
        if _traffic_required(mode):
            traffic_ready = any(by[k].status == OK for k in TRAFFIC_KEYS if k in by)
            level = 'FULL' if (runtime_ready and traffic_ready) else 'PARTIAL'
        else:
            level = 'FULL' if runtime_ready else 'PARTIAL'
    return {'level': level, 'checks': [c.to_dict() for c in checks]}


def plan_heal(p: dict, mode: str = '') -> list:
    """Pure: from gathered primitives, list the SAFE auto-heal actions worth attempting on the device.
    Only reversible/idempotent fixes. The IO executor (main.py) runs them over SSH and re-gathers.
    Version mismatch and missing installs are NOT auto-healed (they need a human install) — their
    Check.fix text already says what to do."""
    actions: list[HealAction] = []
    reachable = bool(p.get('device_registered')) and bool(p.get('ssh_ok'))
    if reachable and not p.get('frida_device'):
        actions.append(HealAction('start_frida_server', 'Start frida-server on device',
                                  'frida-server is not running on the device — starting it so Frida can attach.'))
    return actions
