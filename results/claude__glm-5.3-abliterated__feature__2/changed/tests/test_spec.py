import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    return {"title": "t", "detection": detection, **extra}


def test_modifiers_and_case():
    r = rule({
        "sel": {
            "service": "SSHD",
            "msg|contains": ["Failed", "denied"],
            "path|startswith": "/var/log",
            "host|endswith": ".local",
        },
        "condition": "sel",
    })
    assert match(r, {"service": "sshd", "msg": "login FAILED", "path": "/var/log/x", "host": "a.local"})
    assert not match(r, {"service": "sshd", "msg": "login other", "path": "/var/log/x", "host": "a.local"})
    assert match(r, {"service": "sshd", "msg": "login denied", "path": "/var/log/x", "host": "a.local"})


def test_numeric_string_compare_and_none():
    r = rule({"sel": {"port": 22}, "condition": "sel"})
    assert match(r, {"port": "22"})
    assert match(r, {"port": 22})
    r2 = rule({"sel": {"user": None}, "condition": "sel"})
    assert match(r2, {})
    assert match(r2, {"user": None})
    assert not match(r2, {"user": ""})
    r3 = rule({"sel": {"user": "x"}, "condition": "sel"})
    assert not match(r3, {})
    assert not match(r3, {"user": None})


def test_wildcards_with_modifiers():
    r = rule({"sel": {"msg|contains": "fail*d"}, "condition": "sel"})
    assert match(r, {"msg": "auth failure ended"})
    assert not match(r, {"msg": "fail"})
    r = rule({"sel": {"msg": "a*b"}, "condition": "sel"})
    assert match(r, {"msg": "ab"})
    assert match(r, {"msg": "axxxb"})
    assert not match(r, {"msg": "xab"})
    r = rule({"sel": {"msg|startswith": "a*c"}, "condition": "sel"})
    assert match(r, {"msg": "abc"})
    assert not match(r, {"msg": "xabc"})
    r = rule({"sel": {"msg|endswith": "a*c"}, "condition": "sel"})
    assert match(r, {"msg": "abc"})
    assert not match(r, {"msg": "abcx"})
    r = rule({"sel": {"msg|contains": "*"}, "condition": "sel"})
    assert match(r, {"msg": ""})
    assert match(r, {"msg": "anything"})


def test_re():
    r = rule({"sel": {"msg|re": "Fail[0-9]+"}, "condition": "sel"})
    assert match(r, {"msg": "xx Fail42 yy"})
    assert not match(r, {"msg": "xx fail42 yy"})
    assert not match(r, {"msg": 42})


def test_list_and_all():
    r = rule({"sel": {"a": ["x", "y"], "b|all": ["a*", "*1"]}, "condition": "sel"})
    assert match(r, {"a": "x", "b": "a1"})
    assert not match(r, {"a": "z", "b": "a1"})
    assert not match(r, {"a": "x", "b": "a2"})


def test_selection_list():
    r = rule({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": "3"})


def test_conditions_precedence():
    d = {
        "a": {"x": "1"},
        "b": {"x": "2"},
        "c": {"x": "3"},
        "condition": "a or b and not c",
    }
    r = rule(d)
    assert match(r, {"x": "1"})
    assert match(r, {"x": "2"})
    assert not match(r, {"x": "3"})
    d["condition"] = "(a or b) and not c"
    assert not match(r, {"x": "3"})
    d["condition"] = "NOT a AND (b OR c)"
    assert not match(r, {"x": "1"})
    assert match(r, {"x": "2"})


def test_of_patterns():
    d = {
        "sel_a": {"x": "1"},
        "sel_b": {"y": "2"},
        "other": {"z": "3"},
        "condition": "1 of sel_*",
    }
    r = rule(d)
    assert match(r, {"x": "1"})
    assert match(r, {"y": "2"})
    assert not match(r, {"z": "3"})
    d["condition"] = "2 of sel_*"
    assert not match(r, {"x": "1"})
    assert match(r, {"x": "1", "y": "2"})
    d["condition"] = "all of them"
    assert not match(r, {"x": "1", "y": "2"})
    assert match(r, {"x": "1", "y": "2", "z": "3"})
    d["condition"] = "3 of them"
    assert match(r, {"x": "1", "y": "2", "z": "3"})
    d["condition"] = "1 of them"
    assert match(r, {"z": "3"})


@pytest.mark.parametrize("detection", [
    {"sel": {"x|bogus": "1"}, "condition": "sel"},
    {"sel": {"x|re": "("}, "condition": "sel"},
    {"sel": {"x": "1"}, "condition": "sel and"},
    {"sel": {"x": "1"}, "condition": "nope"},
    {"sel": {"x": "1"}, "condition": "1 of zzz*"},
    {"sel": {"x": "1"}, "condition": "1 of them*"},
    {"sel": {"x": "1"}},
    {"sel": {"x": "1"}, "condition": ""},
    {"sel": {"x": "1"}, "condition": "sel )"},
])
def test_validation_errors(detection):
    r = rule(detection)
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {})
    with pytest.raises(RuleError):
        run(r, [])


def test_validate_ok():
    validate(rule({"sel": {"a|all": ["1", "2"]}, "condition": "sel"}))
    validate(rule({"sel": {"a": "1"}, "condition": "1 of them"}))


def test_run_without_threshold():
    r = rule({"sel": {"x": "1"}, "condition": "sel"})
    events = [{"x": "1", "ts": 5}, {"x": "2", "ts": 6}, {"x": "1", "ts": 7}]
    assert run(r, events) == [{"title": "t", "ts": 5}, {"title": "t", "ts": 7}]
    r["threshold"] = {"count": 99, "seconds": 1, "by": "x"}
    assert match(r, {"x": "1", "ts": 5})
    assert run(r, events) == []


def test_threshold_window_and_reset():
    r = rule({"sel": {"msg": "fail"}, "condition": "sel"},
             threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"msg": "fail", "src": "a", "ts": 0},
        {"msg": "fail", "src": "a", "ts": 5},
        {"msg": "fail", "src": "a", "ts": 10},  # alert, span 10 <= 10
        {"msg": "fail", "src": "a", "ts": 11},
        {"msg": "fail", "src": "a", "ts": 15},
        {"msg": "fail", "src": "a", "ts": 21},  # [11,15,21] span 10
        {"msg": "fail", "src": "a", "ts": 25},
        {"msg": "fail", "src": "a", "ts": 30},
        {"msg": "fail", "src": "a", "ts": 36},  # 25 expires: [30,36]
        {"msg": "fail", "src": "a", "ts": 37},  # [30,36,37] span 7
        {"msg": "fail", "src": "b", "ts": 12},
        {"msg": "fail", "src": "b", "ts": 13},
        {"msg": "fail", "src": "b", "ts": 19},
        {"msg": "fail", "ts": 12},
    ]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 10, "key": "a"},
        {"title": "t", "ts": 21, "key": "a"},
        {"title": "t", "ts": 37, "key": "a"},
        {"title": "t", "ts": 19, "key": "b"},
    ]


def test_threshold_key_type_preserved():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
             threshold={"count": 2, "seconds": 5, "by": "src"})
    events = [{"x": "1", "src": 42, "ts": 1}, {"x": "1", "src": 42, "ts": 2}]
    assert run(r, events) == [{"title": "t", "ts": 2, "key": 42}]
