"""Selection matching (SPEC.md rules 1-6)."""

import pytest

from rules import RuleError, match


def rule_with(selection, condition="sel"):
    return {"title": "t", "detection": {"sel": selection, "condition": condition}}


def test_equality():
    rule = rule_with({"service": "sshd"})
    assert match(rule, {"service": "sshd"})
    assert not match(rule, {"service": "cron"})


def test_all_keys_must_match():
    rule = rule_with({"service": "sshd", "port": "22"})
    assert match(rule, {"service": "sshd", "port": "22"})
    assert not match(rule, {"service": "sshd", "port": "80"})
    assert not match(rule, {"service": "sshd"})  # missing field


def test_list_values_or():
    rule = rule_with({"service": ["sshd", "ssh"]})
    assert match(rule, {"service": "sshd"})
    assert match(rule, {"service": "ssh"})
    assert not match(rule, {"service": "cron"})


def test_all_modifier():
    # with |all, every value must match; with eq, "match" means equality
    rule = rule_with({"src|all": ["10.1", "10.1"]})
    assert match(rule, {"src": "10.1"})
    rule2 = rule_with({"src|all": ["10.1", "10.2"]})
    assert not match(rule2, {"src": "10.1"})
    # field|all combined with a modifier: every value must match
    # field|modifier|all: every value must match (spec order: modifier before all)
    rule3 = rule_with({"src|startswith|all": ["10.", "19"]})
    assert not match(rule3, {"src": "10.1"})      # startswith "10." but not "19"
    assert not match(rule3, {"src": "192.168.1.1"})  # startswith "19" but not "10."
    assert match(rule_with({"src|startswith|all": ["10.", "10"]}), {"src": "10.1"})
    # wildcard works with modifiers too (rule 5)
    rule5 = rule_with({"src|contains|all": ["10.*", "*.1"]})
    assert match(rule5, {"src": "10.1"})


def test_contains():
    rule = rule_with({"msg|contains": "ssword"})
    assert match(rule, {"msg": "Failed password"})
    assert not match(rule, {"msg": "Failed"})


def test_startswith_and_endswith():
    assert match(rule_with({"msg|startswith": "Fail"}), {"msg": "Failed password"})
    assert not match(rule_with({"msg|startswith": "iled"}), {"msg": "Failed"})
    assert match(rule_with({"msg|endswith": "ord"}), {"msg": "Failed password"})
    assert not match(rule_with({"msg|endswith": "ssword"}), {"msg": "passwordextra"})


def test_re_is_case_sensitive_search():
    assert match(rule_with({"msg|re": "ssword"}), {"msg": "Failed password"})
    assert not match(rule_with({"msg|re": "FAILED"}), {"msg": "Failed password"})
    # search semantics, not anchored
    assert match(rule_with({"msg|re": "d.*p"}), {"msg": "Failed password"})


def test_matching_is_case_insensitive_except_re():
    rule = rule_with({"service": "SSHD"})
    assert match(rule, {"service": "sshd"})
    assert match(rule_with({"service": "ssh"}), {"service": "SSH"})
    assert match(rule_with({"msg|contains": "PASS"}), {"msg": "Failed Password"})
    assert not match(rule_with({"msg|re": "PASS"}), {"msg": "Failed Password"})


def test_integers_compared_as_strings():
    rule = rule_with({"port": 22})
    assert match(rule, {"port": "22"})
    assert match(rule, {"port": 22})
    assert not match(rule, {"port": "23"})


def test_wildcard():
    rule = rule_with({"src": "10.*"})
    assert match(rule, {"src": "10.1.1.1"})
    assert match(rule, {"src": "10."})
    assert not match(rule, {"src": "x10.1"})
    # works together with modifiers
    rule2 = rule_with({"msg|contains": "*password*"})
    assert match(rule2, {"msg": "Failed password now"})
    assert not match(rule2, {"msg": "Failed pass"})


def test_none_matches_missing_or_none():
    rule = rule_with({"field": None})
    assert match(rule, {})
    assert match(rule, {"field": None})
    assert not match(rule, {"field": ""})  # empty string is not None
    assert not match(rule, {"field": "x"})


def test_missing_field_matches_nothing_else():
    for sel in ({"f": "x"}, {"f|contains": "x"}, {"f|startswith": "x"},
                {"f|endswith": "x"}, {"f|re": "x"}, {"f": "*"}):
        assert not match(rule_with(sel), {})


def test_list_of_selections_is_or():
    rule = rule_with([{"service": "sshd"}, {"service": "cron"}])
    assert match(rule, {"service": "sshd"})
    assert match(rule, {"service": "cron"})
    assert not match(rule, {"service": "nginx"})


def test_list_item_is_dict():
    with pytest.raises(RuleError):
        validate_rule(rule_with(["oops"]))


def validate_rule(rule):
    from rules import validate

    return validate(rule)