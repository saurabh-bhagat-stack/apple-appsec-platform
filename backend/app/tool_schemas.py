"""Typed argument schemas for the network tools the autonomous loop may dispatch.

Each network tool has a different signature, so a generic "inject url/proxy/verify"
merge breaks tools that do not take those kwargs (e.g. cors_check has no `headers`;
the provider key checks take `key`/`proxy` only, no `url`/`verify`). These schemas
make the split explicit:

  * ``model``  - args the model supplies in ``typed_arguments`` (validated here);
  * ``server`` - connection params the SERVER injects (and that always override the
                 model), so a confirmed target host can never be escaped.

Unknown model args are dropped rather than forwarded, so a stray key never reaches
the tool as an unexpected keyword.
"""
from __future__ import annotations
from typing import Any, Callable
from backend.app.api_testing import PAYLOADS


class ToolArgError(Exception):
    """Raised when the model's typed_arguments are missing/invalid for a tool."""


def _proxy(tr: dict) -> str | None:
    return tr.get('proxy_url') if tr.get('mode') == 'burp' else None


def _verify(tr: dict) -> bool:
    return tr.get('verify_tls', True)


# name -> {'model': {arg: spec}, 'server': fn(target, transport) -> dict}
# spec: {'type': type, 'required': bool, 'default': Any (optional), 'enum': list (optional)}
NETWORK_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    'graphql_introspection': {
        'model': {},
        'server': lambda t, tr: {'url': t['url'], 'headers': {}, 'proxy': _proxy(tr), 'verify': _verify(tr)},
    },
    'cors_check': {
        'model': {},
        'server': lambda t, tr: {'url': t['url'], 'proxy': _proxy(tr), 'verify': _verify(tr)},
    },
    'tls_certificate': {
        'model': {},
        'server': lambda t, tr: {'url': t['url']},
    },
    'http_parameter_probe': {
        'model': {
            'method':       {'type': str,  'required': False, 'default': 'POST'},
            'body':         {'type': dict, 'required': True},
            'parameter':    {'type': str,  'required': True},
            'payload_class': {'type': str, 'required': True, 'enum': list(PAYLOADS)},
        },
        'server': lambda t, tr: {'url': t['url'], 'headers': {}, 'proxy': _proxy(tr), 'verify': _verify(tr)},
    },
    'google_maps_key_check': {
        'model': {'key': {'type': str, 'required': True}},
        'server': lambda t, tr: {'proxy': _proxy(tr)},   # endpoint is fixed inside the tool; no target url
    },
    'firebase_auth_config_check': {
        'model': {'key': {'type': str, 'required': True}},
        'server': lambda t, tr: {'proxy': _proxy(tr)},
    },
}


# Device (on-device runtime) tools. Only the 'model' args are supplied by the model; every other
# parameter the tool takes (engine, host, user, password, bundle_id, out) is SERVER-OWNED and injected
# in main._build_device_args from the registered DeviceSession + vault — the model never sees a
# credential, a host, or the Frida engine, and cannot point a device tool at anything else.
DEVICE_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    'frida_enumerate_apps':   {'model': {}},
    'frida_recipe':           {'model': {'recipe': {'type': str, 'required': True,
                                                     'enum': ['keychain_dump', 'nsuserdefaults_dump', 'ssl_unpin', 'jb_bypass']},
                                          'spawn': {'type': bool, 'required': False}}},
    'frida_run_script':       {'model': {'script': {'type': str, 'required': True},
                                          'spawn': {'type': bool, 'required': False}}},
    'ios_locate_containers':  {'model': {}},
    'ios_filesystem_snapshot':{'model': {'container_path': {'type': str, 'required': True}}},
    'ios_read_storage_item':  {'model': {'rel_path': {'type': str, 'required': True},
                                          'patterns': {'type': list, 'required': False}}},
    'ios_storage_inventory':  {'model': {'patterns': {'type': list, 'required': False}}},
}


def is_network_tool(name: str) -> bool:
    return name in NETWORK_TOOL_SCHEMAS


def is_device_tool(name: str) -> bool:
    return name in DEVICE_TOOL_SCHEMAS


def _coerce(name: str, arg: str, spec: dict, value: Any) -> Any:
    t = spec['type']
    if t is dict and not isinstance(value, dict):
        raise ToolArgError(f"{name}: '{arg}' must be an object")
    if t is list and not isinstance(value, list):
        raise ToolArgError(f"{name}: '{arg}' must be a list")
    if t is bool and not isinstance(value, bool):
        value = str(value).strip().lower() in ('1', 'true', 'yes')
    if t is str and not isinstance(value, str):
        value = str(value)
    if 'enum' in spec and value not in spec['enum']:
        raise ToolArgError(f"{name}: '{arg}' must be one of {spec['enum']}")
    return value


def build_device_model_args(name: str, model_args: dict) -> dict:
    """Validate/keep only the model-supplied args for a device tool (server params injected elsewhere).
    Unknown args are dropped; a missing required arg raises ToolArgError."""
    schema = DEVICE_TOOL_SCHEMAS[name]
    out: dict[str, Any] = {}
    for arg, spec in schema['model'].items():
        if arg in model_args and model_args[arg] is not None:
            out[arg] = _coerce(name, arg, spec, model_args[arg])
        elif spec.get('required'):
            raise ToolArgError(f"{name} requires '{arg}'")
        elif 'default' in spec:
            out[arg] = spec['default']
    return out


def build_network_args(name: str, model_args: dict, target: dict, transport: dict) -> dict:
    """Validate the model's args against the tool schema, then inject server-owned params.

    Raises ToolArgError (not TypeError) on a missing/invalid required arg, so the loop
    records a clear failure instead of crashing the tool call.
    """
    schema = NETWORK_TOOL_SCHEMAS[name]
    out: dict[str, Any] = {}
    for arg, spec in schema['model'].items():
        if arg in model_args and model_args[arg] is not None:
            out[arg] = _coerce(name, arg, spec, model_args[arg])
        elif spec.get('required'):
            raise ToolArgError(f"{name} requires '{arg}'")
        elif 'default' in spec:
            out[arg] = spec['default']
    if name == 'http_parameter_probe':
        out['payloads'] = PAYLOADS.get(out.pop('payload_class'), [])
    out.update(schema['server'](target, transport))   # server params always win
    return out


def model_arg_spec(name: str) -> dict:
    """Serializable description of the args the MODEL must supply for a tool, so the loop
    can advertise it to the model in `allowed_tools` (server-injected params are omitted)."""
    schema = NETWORK_TOOL_SCHEMAS.get(name) or DEVICE_TOOL_SCHEMAS.get(name)
    if not schema:
        return {}
    out = {}
    for arg, spec in schema['model'].items():
        d = {'type': spec['type'].__name__, 'required': bool(spec.get('required'))}
        if 'default' in spec:
            d['default'] = spec['default']
        if 'enum' in spec:
            d['enum'] = spec['enum']
        out[arg] = d
    return out
