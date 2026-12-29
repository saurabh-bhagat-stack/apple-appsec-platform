import json, pytest
from backend.app.engine import parse_decision


def test_plain_json():
    d = parse_decision(json.dumps({'action': 'finish_phase', 'objective': 'done', 'concise_reason': 'ok'}))
    assert d.action == 'finish_phase'


def test_markdown_fenced_json():
    raw = "```json\n" + json.dumps({'action': 'run_tool', 'tool_name': 'cors_check', 'typed_arguments': {}}) + "\n```"
    d = parse_decision(raw)
    assert d.action == 'run_tool' and d.tool_name == 'cors_check'
    assert d.concise_reason  # filled when omitted


def test_json_with_surrounding_prose():
    raw = 'Here is my decision:\n{"action":"update_hypothesis","typed_arguments":{"hypothesis_id":"HYP-1"}}\nThanks!'
    d = parse_decision(raw)
    assert d.action == 'update_hypothesis' and d.typed_arguments['hypothesis_id'] == 'HYP-1'


def test_nested_braces_balanced():
    raw = '{"action":"update_hypothesis","typed_arguments":{"facts":{"impact":{"x":true}}}}'
    assert parse_decision(raw).typed_arguments['facts']['impact']['x'] is True


def test_missing_action_raises():
    with pytest.raises(ValueError):
        parse_decision(json.dumps({'objective': 'no action here'}))


def test_non_json_raises():
    with pytest.raises(ValueError):
        parse_decision('the model refused to answer')
