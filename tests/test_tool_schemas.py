import pytest
from backend.app.tool_schemas import build_network_args, is_network_tool, ToolArgError, model_arg_spec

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
