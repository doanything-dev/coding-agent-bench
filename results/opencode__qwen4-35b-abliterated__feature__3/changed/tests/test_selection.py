import pytest

from rules import RuleError, match


def rule(sel, condition="sel"):
    return {"title": "t", "detection": {"sel": sel, "condition": condition}}


def test_equality_case_insensitive():
    r = rule({"service": "sshd"})
    assert match(r, {"service": "SSHD"})
    assert not match(r, {"service": "cron"})


def test_int_and_str_compare_as_strings():
    r = rule({"port": 22})
    assert match(r, {"port": "22"})
    r2 = rule({"port": "22"})
    assert match(r2, {"port": 22})


def test_modifiers_case_insensitive():
    assert match(rule({"msg|contains": "FAILED"}), {"msg": "Failed password"})
    assert match(rule({"msg|startswith": "failed"}), {"msg": "Failed password"})
    assert match(rule({"msg|endswith": "PASSWORD"}), {"msg": "Failed password"})
    assert not match(rule({"msg|contains": "xyz"}), {"msg": "Failed password"})


def test_re_is_case_sensitive_and_unanchored():
    assert match(rule({"msg|re": "ailed"}), {"msg": "Failed password"})
    assert not match(rule({"msg|re": "FAILED"}), {"msg": "Failed password"})
    assert match(rule({"msg|re": "^Failed"}), {"msg": "Failed password"})


def test_list_values_are_or():
    r = rule({"src|startswith": ["10.", "192.168."]})
    assert match(r, {"src": "10.0.0.1"})
    assert match(r, {"src": "192.168.1.1"})
    assert not match(r, {"src": "172.16.0.1"})


def test_all_modifier_requires_every_value():
    r = rule({"tags|contains|all": ["urgent", "ssh"]})
    assert match(r, {"tags": "urgent ssh alert"})
    assert not match(r, {"tags": "urgent only"})


def test_all_without_modifier():
    r = rule({"src|all": ["1*", "*1"]})
    assert match(r, {"src": "10.0.0.1"})
    assert not match(r, {"src": "10.0.0.2"})


def test_multiple_keys_are_and():
    r = rule({"service": "sshd", "msg|contains": "Failed"})
    assert match(r, {"service": "sshd", "msg": "Failed password"})
    assert not match(r, {"service": "sshd", "msg": "accepted"})
    assert not match(r, {"service": "cron", "msg": "Failed"})


def test_selection_list_is_or():
    r = rule([{"service": "sshd"}, {"service": "openvpn"}])
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "openvpn"})
    assert not match(r, {"service": "cron"})


def test_wildcard():
    assert match(rule({"src": "10.*"}), {"src": "10.0.0.1"})
    assert match(rule({"src": "10.*"}), {"src": "10."})
    assert not match(rule({"src": "10.*"}), {"src": "11.0.0.1"})
    assert match(rule({"src": "10.*1"}), {"src": "10.0.0.1"})
    # wildcard works with modifiers
    assert match(rule({"src|startswith": "10.*"}), {"src": "10.0.0.1"})
    assert match(rule({"msg|contains": "*password*"}), {"msg": "Failed password now"})
    # other characters are literal
    assert not match(rule({"src": "10.0.0.1"}), {"src": "10x0x0x1"})


def test_none_value():
    r = rule({"field": None})
    assert match(r, {})
    assert match(r, {"field": None})
    assert not match(r, {"field": ""})
    assert not match(r, {"field": "x"})


def test_missing_field_matches_nothing_else():
    assert not match(rule({"a": "x"}), {})
    assert not match(rule({"a|contains": "x"}), {})
    assert not match(rule({"a|re": "x"}), {})
    # but None in a list still matches a missing field
    assert match(rule({"a": [None, "x"]}), {})


def test_empty_string_is_not_none():
    assert match(rule({"a": ""}), {"a": ""})
    assert not match(rule({"a": None}), {"a": ""})


def test_invalid_selection_errors():
    with pytest.raises(RuleError):
        match(rule({"a|bogus": "x"}), {"a": "x"})
    with pytest.raises(RuleError):
        match(rule({"a|re": "("}), {"a": "x"})