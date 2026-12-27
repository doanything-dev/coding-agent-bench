import pytest

from rules import RuleError, match


def rule_for(selection, condition="sel"):
    return {"title": "t", "detection": {"sel": selection, "condition": condition}}


def m(selection, event):
    return match(rule_for(selection), event)


def test_equality_case_insensitive():
    assert m({"service": "SSHD"}, {"service": "sshd"})
    assert m({"service": "sshd"}, {"service": "SSHd"})
    assert not m({"service": "sshd"}, {"service": "cron"})


def test_integers_compare_as_strings():
    assert m({"port": 22}, {"port": "22"})
    assert m({"port": "22"}, {"port": 22})
    assert not m({"port": "22"}, {"port": 23})


def test_multiple_keys_are_anded():
    sel = {"service": "sshd", "src": "10.0.0.1"}
    assert m(sel, {"service": "sshd", "src": "10.0.0.1"})
    assert not m(sel, {"service": "sshd", "src": "10.0.0.2"})
    assert not m(sel, {"service": "cron", "src": "10.0.0.1"})


def test_list_value_is_or():
    assert m({"service": ["sshd", "cron"]}, {"service": "sshd"})
    assert m({"service": ["sshd", "cron"]}, {"service": "cron"})
    assert not m({"service": ["sshd", "cron"]}, {"service": "nginx"})


def test_all_requires_every_value():
    # contains|all: the field must contain both values
    sel = {"msg|contains|all": ["Failed", "password"]}
    assert m(sel, {"msg": "Failed password for root"})
    assert not m(sel, {"msg": "Failed login"})
    # case-insensitive: order does not matter
    assert m(sel, {"msg": "password failed"})
    # equality|all: the field must equal every value
    assert m({"src|all": ["10.0.0.1"]}, {"src": "10.0.0.1"})
    assert not m({"src|all": ["10.", "192.168."]}, {"src": "10.0.0.1"})


def test_field_all_without_modifier_is_valid():
    assert m({"src|all": ["10.0.0.1"]}, {"src": "10.0.0.1"})


def test_list_of_selections_is_or():
    sel = [{"service": "sshd"}, {"service": "cron"}]
    assert m(sel, {"service": "sshd"})
    assert m(sel, {"service": "cron"})
    assert not m(sel, {"service": "nginx"})


def test_contains():
    assert m({"msg|contains": "failed password"}, {"msg": "Failed PASSWORD for root"})
    assert not m({"msg|contains": "failed password"}, {"msg": "accepted password"})


def test_startswith_endswith():
    assert m({"src|startswith": "192.168."}, {"src": "192.168.1.5"})
    assert not m({"src|startswith": "192.168."}, {"src": "10.192.168.1"})
    assert m({"file|endswith": ".log"}, {"file": "app.LOG"})
    assert not m({"file|endswith": ".log"}, {"file": "app.log.bak"})


def test_re_is_case_sensitive_and_search():
    assert m({"msg|re": r"failed\s+password"}, {"msg": "failed  password for root"})
    assert not m({"msg|re": r"failed\s+password"}, {"msg": "Failed password"})
    # search semantics: not anchored
    assert m({"msg|re": "password"}, {"msg": "Failed password attempt"})


def test_re_is_anchored_when_written_so():
    assert not m({"msg|re": r"^failed"}, {"msg": "not failed"})
    assert m({"msg|re": r"^failed"}, {"msg": "failed here"})


def test_wildcard_equality():
    assert m({"src": "10.*"}, {"src": "10.0.0.1"})
    assert m({"src": "10.*"}, {"src": "10."})  # * matches zero characters
    assert not m({"src": "10.*"}, {"src": "192.168.0.1"})
    assert m({"msg": "*password*"}, {"msg": "Failed password"})
    # other characters are literal
    assert not m({"src": "10.x"}, {"src": "10a1"})
    assert m({"src": "10.0.0.1"}, {"src": "10.0.0.1"})


def test_wildcard_with_modifiers():
    assert m({"src|startswith": "10.*"}, {"src": "10.0.0.1"})
    assert not m({"src|startswith": "10.*"}, {"src": "192.168.0.1"})
    assert m({"msg|contains": "*pass*word"}, {"msg": "Failed password"})
    assert m({"file|endswith": "*.log"}, {"file": "app.log"})
    assert not m({"file|endswith": "*.log"}, {"file": "app.txt"})


def test_wildcard_is_case_insensitive():
    assert m({"msg|contains": "*PASS*"}, {"msg": "failed password attempt"})


def test_none_value_matches_missing_or_none():
    assert m({"dst": None}, {})
    assert m({"dst": None}, {"dst": None})
    assert not m({"dst": None}, {"dst": ""})
    assert not m({"dst": None}, {"dst": "x"})


def test_empty_string_is_not_none():
    assert m({"dst": ""}, {"dst": ""})
    assert not m({"dst": ""}, {})
    assert not m({"dst": ""}, {"dst": None})


def test_missing_field_matches_nothing_else():
    assert not m({"service": "sshd"}, {})
    assert not m({"service|contains": "ssh"}, {})
    assert not m({"service|re": "ssh"}, {"service": None})
    assert not m({"service": ["a", "b"]}, {})


def test_none_in_list():
    assert m({"dst": ["x", None]}, {})
    assert m({"dst": ["x", None]}, {"dst": None})
    assert m({"dst": ["x", None]}, {"dst": "x"})
    assert not m({"dst": ["x", None]}, {"dst": "y"})


def test_unknown_modifier_raises():
    with pytest.raises(RuleError):
        match(rule_for({"msg|glob": "*x*"}), {"msg": "x"})
    # a known modifier does not raise
    assert m({"msg|contains": "x"}, {"msg": "x"})


def test_invalid_regex_raises():
    with pytest.raises(RuleError):
        match(rule_for({"msg|re": "("}), {"msg": "x"})


def test_key_with_modifier_and_all_orders():
    # field|modifier|all is the documented form
    assert m({"msg|contains|all": ["a", "b"]}, {"msg": "bab"})
    # field|all without another modifier is valid (tested above)
