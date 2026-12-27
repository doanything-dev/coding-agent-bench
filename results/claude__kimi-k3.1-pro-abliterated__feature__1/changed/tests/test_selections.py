import pytest

from rules import RuleError, match, run, validate


def make_rule(selection=None, condition="sel"):
    return {
        "title": "test",
        "detection": {"sel": selection or {"service": "sshd"}, "condition": condition},
    }


@pytest.mark.parametrize(
    ("modifier", "value", "event_value", "expected"),
    [
        (None, "sshd", "SSHd", True),
        (None, 22, "22", True),
        (None, "sshd", "ssh", False),
        ("contains", "pass", "Failed PASSword", True),
        ("contains", "pass", "passwordless", True),
        ("contains", "pass", "failed login", False),
        ("startswith", "failed", "FAILED password", True),
        ("startswith", "failed", "a failed password", False),
        ("endswith", "word", "Failed passWORD", True),
        ("endswith", "word", "password failed", False),
        ("re", "Failed [a-z]+", "a Failed password!", True),
        ("re", "failed", "FAILED", False),
        ("re", "^Failed", "a Failed password", False),
        ("re", "password$", "Failed password", True),
    ],
)
def test_modifiers(modifier, value, event_value, expected):
    key = "field" if modifier is None else f"field|{modifier}"
    assert match(make_rule({key: value}), {"field": event_value}) is expected


def test_and_fields_and_or_values():
    rule = make_rule({"service": ["sshd", "login"], "msg|contains": ["failure", "error"]})
    assert match(rule, {"service": "SSHD", "msg": "authentication FAILURE"})
    assert match(rule, {"service": "login", "msg": "ERROR"})
    assert not match(rule, {"service": "sshd", "msg": "accepted"})
    assert not match(rule, {"service": "cron", "msg": "failure"})


@pytest.mark.parametrize(
    ("key", "values", "matching"),
    [
        ("field|all", ["ab", "a*b"], "ab"),
        ("field|contains|all", ["a", "b"], "ab"),
        ("field|startswith|all", ["ab", "a*"], "abc"),
        ("field|endswith|all", ["ab", "*b"], "ab"),
        ("field|re|all", ["a", "b"], "ab"),
    ],
)
def test_all_requires_every_value(key, values, matching):
    rule = make_rule({key: values})
    assert match(rule, {"field": matching})
    assert not match(rule, {"field": "a"})
    assert not match(rule, {"field": "b"})
    assert not match(rule, {})


def test_alternative_selection_dicts():
    rule = make_rule([{"service": "sshd"}, {"service": "login", "code": 2}])
    assert match(rule, {"service": "sshd"})
    assert match(rule, {"service": "login", "code": "2"})
    assert not match(rule, {"service": "login", "code": 1})
    assert not match(rule, {"service": "cron"})


@pytest.mark.parametrize(
    ("key", "value", "matching", "non_matching"),
    [
        ("field", "ab*", "ab", "ba"),
        ("field", "a*c", "a-anything-c", "a-anything-d"),
        ("field", "*", "anything", None),
        ("field", "a*", "a", "ba"),
        ("field", "*a", "a", "ab"),
        ("field|contains", "a*c", "xxa-middle-cxx", "xxabx"),
        ("field|contains|all", "a*", "xa", "xb"),
        ("field|startswith", "a*c", "a-middle-c-tail", "xa-middle-c"),
        ("field|startswith|all", "a*", "abc", "xabc"),
        ("field|endswith", "a*c", "head-a-middle-c", "a-middle-c-tail"),
        ("field|endswith|all", "*c", "abc", "abcd"),
    ],
)
def test_wildcards(key, value, matching, non_matching):
    rule = make_rule({key: value})
    assert match(rule, {"field": matching})
    if non_matching is not None:
        assert not match(rule, {"field": non_matching})


def test_wildcards_are_not_anchored_and_all_is_applied_per_value():
    rule = make_rule({"field|contains|all": ["a*", "*c"]})
    assert match(rule, {"field": "xa-middle-cx"})
    assert not match(rule, {"field": "xa"})
    assert not match(rule, {"field": "xc"})


def test_only_star_is_special():
    rule = make_rule({"field": "a.b[?]\\$^+|{}()"})
    assert match(rule, {"field": "a.b[?]\\$^+|{}()"})
    assert not match(rule, {"field": "axb[?]\\$^+|{}()"})


def test_regex_does_not_interpret_star_as_wildcard():
    rule = make_rule({"field|re": "a*"})
    assert match(rule, {"field": "bbb"})
    assert match(rule, {"field": "aaa"})


def test_none_and_missing_fields():
    assert match(make_rule({"field": None}), {})
    assert match(make_rule({"field": None}), {"field": None})
    assert not match(make_rule({"field": None}), {"field": ""})
    assert not match(make_rule({"field": ""}), {})
    assert not match(make_rule({"field": "*"}), {})
    assert not match(make_rule({"field|contains": "x"}), {"field": None})
    assert not match(make_rule({"field|all": [None, "x"]}), {})
    assert match(make_rule({"field|all": [None, None]}), {})


@pytest.mark.parametrize("pattern", ["[", "a{4294967296}"])
def test_invalid_regex_is_a_rule_error_everywhere(pattern):
    rule = make_rule({"field|re": pattern})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"field": "x"})
    with pytest.raises(RuleError):
        run(rule, [])


@pytest.mark.parametrize("key", ["field|unknown", "field|contains|any", "field|contains|all|extra"])
def test_unknown_or_invalid_modifiers(key):
    rule = make_rule({key: "x"})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"field": "x"})
    with pytest.raises(RuleError):
        run(rule, [])
