import os, tempfile
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
import pytest
from pathlib import Path
import backend.app.main  # noqa: F401  (populate the tool registry so signature-based drivability works)
from backend.app.tool_schemas import (build_network_args, is_network_tool, ToolArgError, model_arg_spec,
                                       is_artifact_tool, is_model_drivable, build_artifact_args,
                                       artifact_tool_requirements)

TARGET = {'id': 'T', 'url': 'https://uat.example.test/api', 'host': 'uat.example.test', 'kind': 'http'}
DIRECT = {'mode': 'direct'}
BURP = {'mode': 'burp', 'proxy_url': 'http://127.0.0.1:8080', 'verify_tls': False}


def test_identifies_network_tools():
    assert is_network_tool('cors_check')
    assert not is_network_tool('dummy_probe')


def test_parameter_probe_maps_payload_class_and_injects_transport():
    args = build_network_args('http_parameter_probe',
                              {'body': {'q': 'x'}, 'parameter': 'q', 'payload_class': 'sqli'},
                              TARGET, BURP)
    assert args['url'] == TARGET['url']            # server owns destination
    assert args['proxy'] == 'http://127.0.0.1:8080' and args['verify'] is False
    assert isinstance(args['payloads'], list) and args['payloads']  # payload_class -> payloads
    assert 'payload_class' not in args
    assert args['method'] == 'POST'                 # default applied


def test_parameter_probe_rejects_missing_and_bad_args():
    with pytest.raises(ToolArgError):
        build_network_args('http_parameter_probe', {'parameter': 'q', 'payload_class': 'sqli'}, TARGET, DIRECT)  # no body
    with pytest.raises(ToolArgError):
        build_network_args('http_parameter_probe', {'body': {}, 'parameter': 'q', 'payload_class': 'nope'}, TARGET, DIRECT)  # bad enum
    with pytest.raises(ToolArgError):
        build_network_args('http_parameter_probe', {'body': 'notdict', 'parameter': 'q', 'payload_class': 'sqli'}, TARGET, DIRECT)  # body not object


def test_cors_check_has_no_headers_kwarg():
    args = build_network_args('cors_check', {'url': 'https://evil.example/'}, TARGET, DIRECT)
    assert set(args) == {'url', 'proxy', 'verify'}  # matches cors_check(url, proxy, verify)
    assert args['url'] == TARGET['url']             # model-supplied url ignored


def test_tls_certificate_only_url():
    args = build_network_args('tls_certificate', {}, TARGET, BURP)
    assert args == {'url': TARGET['url']}           # tls_certificate(url) takes nothing else


def test_provider_key_check_takes_key_and_proxy_only():
    args = build_network_args('google_maps_key_check', {'key': 'AIza-test'}, TARGET, DIRECT)
    assert args == {'key': 'AIza-test', 'proxy': None}   # no url / verify / headers
    with pytest.raises(ToolArgError):
        build_network_args('firebase_auth_config_check', {}, TARGET, DIRECT)   # key required


def test_unknown_model_args_are_dropped():
    args = build_network_args('graphql_introspection', {'bogus': 1, 'url': 'https://evil/'}, TARGET, DIRECT)
    assert 'bogus' not in args and args['url'] == TARGET['url']


def test_model_arg_spec_advertises_only_model_args():
    spec = model_arg_spec('http_parameter_probe')
    assert spec['body']['required'] and spec['body']['type'] == 'dict'
    assert spec['payload_class']['enum'] and spec['method']['default'] == 'POST'
    assert 'url' not in spec and 'proxy' not in spec          # server-injected, not advertised
    assert model_arg_spec('cors_check') == {}                 # no model args
    assert model_arg_spec('not_a_tool') == {}


# --- static battery (artifact) tool contract -------------------------------------------------

_ART_CTX = {'root': Path('/ws'), 'out': Path('/ws/o.json'), 'info': Path('/ws/App/Info.plist'),
            'xcprivacy': Path('/ws/App/PrivacyInfo.xcprivacy'), 'app': Path('/ws/App.app'),
            'jsbundle_dir': Path('/ws/App')}


def test_tree_analyzer_injects_root_and_out_and_drops_model_path():
    # the model's guessed path= must be ignored; server owns root/out
    args = build_artifact_args('plist_parse', {'path': '/etc/passwd', 'root': '/evil'}, _ART_CTX)
    assert args == {'root': Path('/ws'), 'out': Path('/ws/o.json')}
    assert is_artifact_tool('macho_analyze') and is_artifact_tool('embedded_secret_scan')
    assert model_arg_spec('plist_parse') == {}                # advertised as taking no args


def test_located_file_analyzers_inject_the_right_file():
    assert build_artifact_args('usage_descriptions', {}, _ART_CTX) == {'info_plist': Path('/ws/App/Info.plist')}
    assert build_artifact_args('privacy_manifest', {}, _ART_CTX) == {'path': Path('/ws/App/PrivacyInfo.xcprivacy')}
    assert build_artifact_args('mac_update_detect', {}, _ART_CTX) == {'app': Path('/ws/App.app'), 'out': Path('/ws/o.json')}


def test_artifact_tool_refused_when_build_lacks_the_input():
    bare = {'root': Path('/ws'), 'out': Path('/ws/o.json')}   # no info/xcprivacy/app located
    assert artifact_tool_requirements('privacy_manifest') == ['xcprivacy']
    for name in ('usage_descriptions', 'privacy_manifest', 'mac_update_detect', 'hermes_detect'):
        with pytest.raises(ToolArgError):
            build_artifact_args(name, {}, bare)
    # a tree analyzer still runs with only root/out present
    assert build_artifact_args('strings_extract', {}, bare) == bare


def test_artifact_tool_refused_when_nothing_extracted():
    with pytest.raises(ToolArgError):
        build_artifact_args('plist_parse', {}, {})            # no root at all


def test_model_drivable_includes_artifact_network_device_research_mcp_only():
    for n in ('plist_parse', 'entitlements_scan', 'cors_check', 'frida_enumerate_apps', 'web_search', 'mcp_call'):
        assert is_model_drivable(n), n
    # operator/pipeline tools the server cannot build args for are NOT drivable
    for n in ('safe_extract', 'import_har', 'snapshot_compare', 'mac_pkg_expand', 'mac_dmg_inventory',
              'keychain_inspect_snapshot', 'graphql_operation_catalog', 'hermes_find_toolchain', 'ios_ssh_profile'):
        assert not is_model_drivable(n), n
