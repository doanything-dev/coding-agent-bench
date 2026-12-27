import re

import pytest

from rules import RuleError, match, run, validate


def rule(detection, threshold=None, title="t"):
    r = {"title": title, "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


# --- selections ---------------------------------------------------------

def test_equality_and_string_coercion():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "sshd", "extra": 1})
    assert not match(r, {"service": "cron"})
    assert match({"detection": {"sel": {"port": 22}, "condition": "sel"}},
                 {"port": "22"})


def test_multiple_keys_are_and():
    r = rule({"sel": {"a": "1", "b": "2"}, "condition": "sel"})
    assert match(r, {"a": "1", "b": "2"})
    assert not match(r, {"a": "1"})
    assert not match(r, {"a": "1", "b": "3"})


def test_list_of_values_is_or():
    r = rule({"sel": {"service": ["sshd", "cron"]}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "at"})


def test_list_selection_is_or_of_dicts():
    r = rule({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": "2"})


def test_all_modifier_on_list_is_and():
    r = rule({"sel": {"msg|all|contains": ["a", "b"]}, "condition": "sel"})
    assert match(r, {"msg": "a b c"})
    assert not match(r, {"msg": "a c"})


def test_modifiers():
    r = rule({"sel": {"msg|contains": "Fail",
                      "cmd|startswith": "sudo",
                      "path|endswith": ".sh",
                      "user|re": "ro+t"},
              "condition": "sel"})
    assert match(r, {"msg": "Failed password", "cmd": "sudo ls",
                     "path": "/bin/x.sh", "user": "root"})
    assert not match(r, {"msg": "Accepted password", "cmd": "sudo ls",
                         "path": "/bin/x.sh", "user": "root"})
    # re is case-sensitive and uses search semantics
    r2 = rule({"sel": {"user|re": "ROOT"}, "condition": "sel"})
    assert not match(r2, {"user": "root"})
    r3 = rule({"sel": {"user|re": "oo"}, "condition": "sel"})
    assert match(r3, {"user": "root"})


def test_case_insensitive_except_re():
    r = rule({"sel": {"msg|contains": "FAILED", "u": "RoOt"}, "condition": "sel"})
    assert match(r, {"msg": "failed password", "u": "root"})


def test_wildcards():
    r = rule({"sel": {"ip": "10.*", "msg|startswith": "Fail*"}, "condition": "sel"})
    assert match(r, {"ip": "10.0.0.1", "msg": "Failed"})
    assert match(r, {"ip": "10.", "msg": "Fail"})
    assert not match(r, {"ip": "192.168.0.1", "msg": "Failed"})
    # wildcards work with endswith too
    r2 = rule({"sel": {"p|endswith": "*.sh"}, "condition": "sel"})
    assert match(r2, {"p": "a/b.sh"})
    assert not match(r2, {"p": "a/b.sh2"})


def test_none_and_missing_fields():
    r = rule({"sel": {"x": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})
    assert not match(r, {"x": "v"})
    # a missing field matches nothing else
    r2 = rule({"sel": {"x": "v"}, "condition": "sel"})
    assert not match(r2, {})


# --- conditions ---------------------------------------------------------

def test_boolean_operators_and_parens():
    d = {"a": {"x": "1"}, "b": {"y": "2"}, "c": {"z": "3"}}
    assert match(rule({**d, "condition": "a and b"}, ), {"x": "1", "y": "2"})
    assert not match(rule({**d, "condition": "a and b"}), {"x": "1"})
    assert match(rule({**d, "condition": "a or b"}), {"y": "2"})
    assert match(rule({**d, "condition": "not a"}), {})
    assert match(rule({**d, "condition": "not (a and b)"}), {"x": "1"})
    # precedence: not > and > or
    assert match(rule({**d, "condition": "a or b and c"}), {"x": "1", "z": "3"})
    assert not match(rule({**d, "condition": "(a or b) and c"}), {"x": "1"})
    # case-insensitive operators
    assert match(rule({**d, "condition": "NOT a AND b OR c"}), {"z": "3"})


def test_of_patterns():
    sels = {"s1": {"x": "1"}, "s2": {"y": "1"}, "s3": {"z": "1"}}
    r = rule({**sels, "condition": "1 of them"})
    assert match(r, {"y": "1"})
    assert not match(r, {})
    r = rule({**sels, "condition": "all of them"})
    assert match(r, {"x": "1", "y": "1", "z": "1"})
    assert not match(r, {"x": "1", "y": "1"})
    r = rule({**sels, "condition": "2 of them"})
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})
    r = rule({**sels, "condition": "1 of s*"})
    assert match(r, {"z": "1"})
    r = rule({**sels, "condition": "all of s1*"})
    assert match(r, {"x": "1"})
    # pattern matching nothing is an error
    with pytest.raises(RuleError):
        match(rule({**sels, "condition": "1 of q*"}), {"x": "1"})


# --- validation ---------------------------------------------------------

def test_validate_errors():
    with pytest.raises(RuleError):
        validate({"detection": {}})
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x|bogus": "1"}, "condition": "sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x|re": "("}, "condition": "sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "nope"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "sel and"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "(sel"}))
    # match and run raise the same errors
    with pytest.raises(RuleError):
        match(rule({"sel": {"x": "1"}, "condition": "nope"}), {})
    with pytest.raises(RuleError):
        run(rule({"sel": {"x|bogus": "1"}, "condition": "sel"}), [])


# --- running ------------------------------------------------------------

def test_run_without_threshold():
    r = rule({"sel": {"x": "1"}, "condition": "sel"}, title="Hit")
    events = [{"x": "1", "ts": 1}, {"x": "2", "ts": 2}, {"x": "1", "ts": 3}]
    assert run(r, events) == [{"title": "Hit", "ts": 1}, {"title": "Hit", "ts": 3}]


def test_run_with_threshold():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
             threshold={"count": 3, "seconds": 60, "by": "src"}, title="Brute")
    events = [
        {"x": "1", "ts": 0, "src": "a"},
        {"x": "1", "ts": 10, "src": "b"},
        {"x": "1", "ts": 30, "src": "a"},
        {"x": "1", "ts": 61, "src": "a"},   # window 0..61 too wide, slides
        {"x": "1", "ts": 70, "src": "a"},   # 30,61,70 -> alert
        {"x": "1", "ts": 71, "src": "a"},   # group reset, only 1 event
        {"x": "1", "ts": 72},               # no src -> ignored
    ]
    alerts = run(r, events)
    assert alerts == [{"title": "Brute", "ts": 70, "key": "a"}]


def test_threshold_group_keys_are_kept_as_is():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
             threshold={"count": 1, "seconds": 10, "by": "src"})
    alerts = run(r, [{"x": "1", "ts": 5, "src": 7}, {"x": "1", "ts": 6, "src": "7"}])
    assert alerts == [
        {"title": "t", "ts": 5, "key": 7},
        {"title": "t", "ts": 6, "key": "7"},
    ]


def test_threshold_exact_boundary():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
             threshold={"count": 2, "seconds": 10, "by": "src"})
    assert run(r, [{"x": "1", "ts": 0, "src": "a"},
                   {"x": "1", "ts": 10, "src": "a"}]) == \
        [{"title": "t", "ts": 10, "key": "a"}]
    assert run(r, [{"x": "1", "ts": 0, "src": "a"},
                   {"x": "1", "ts": 11, "src": "a"},
                   {"x": "1", "ts": 11, "src": "a"}]) == \
        [{"title": "t", "ts": 11, "key": "a"}]
