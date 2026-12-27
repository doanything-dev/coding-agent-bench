import pytest

from rules import RuleError, match, run, validate


def rule(detection, threshold=None):
    r = {"title": "t", "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


def test_and_or_list_and_none():
    r = rule({
        "a": {"service": "sshd", "user": ["root", "admin"]},
        "b": [{"x": 1}, {"x": "2"}],
        "condition": "a or b",
    })
    assert match(r, {"service": "SSHD", "user": "ADMIN"})
    assert match(r, {"x": 1})
    assert match(r, {"x": 2})
    assert not match(r, {"x": 3})
    assert not match(r, {"service": "sshd"})

    r = rule({"a": {"x": None}, "condition": "a"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})
    assert not match(r, {"x": "None"})

    r = rule({"a": {"x": "y"}, "condition": "a"})
    assert not match(r, {})
    assert not match(r, {"x": None})


def test_modifiers_and_strings():
    r = rule({"s": {"msg|contains": "Failed", "src|startswith": "10.", "host|endswith": ".local"}, "condition": "s"})
    assert match(r, {"msg": "Login failed password", "src": "10.1.2.3", "host": "box.LOCAL"})
    assert not match(r, {"msg": "ok", "src": "10.1.2.3", "host": "box.local"})
    assert match(rule({"s": {"n": 22}, "condition": "s"}), {"n": "22"})
    assert match(rule({"s": {"n": "22"}, "condition": "s"}), {"n": 22})


def test_wildcards():
    r = rule({"s": {"msg|contains": "fail*password"}, "condition": "s"})
    assert match(r, {"msg": "xx FAILED password yy"})
    assert not match(r, {"msg": "xx fail yy"})

    r = rule({"s": {"msg": "ab*cd"}, "condition": "s"})
    assert match(r, {"msg": "abXXXCD"})
    assert match(r, {"msg": "abcd"})
    assert not match(r, {"msg": "xabcd"})

    r = rule({"s": {"msg|startswith": "a*b"}, "condition": "s"})
    assert match(r, {"msg": "aXXbmore"})
    assert not match(r, {"msg": "XaXXb"})

    r = rule({"s": {"msg|endswith": "a*b"}, "condition": "s"})
    assert match(r, {"msg": "xxaXXb"})
    assert not match(r, {"msg": "xxaXXbmore"})


def test_re_is_case_sensitive_search():
    r = rule({"s": {"msg|re": "Failed.*password"}, "condition": "s"})
    assert match(r, {"msg": "prefix Failed 123 password suffix"})
    assert not match(r, {"msg": "failed password"})
    with pytest.raises(RuleError):
        validate(rule({"s": {"msg|re": "("}, "condition": "s"}))


def test_all_modifier():
    r = rule({"s": {"src|startswith|all": ["10.", "10.1."]}, "condition": "s"})
    assert match(r, {"src": "10.1.5.4"})
    assert not match(r, {"src": "10.2.5.4"})

    r = rule({"s": {"src|all": ["10.*", "10.1*"]}, "condition": "s"})
    assert match(r, {"src": "10.1.5"})
    assert not match(r, {"src": "10.2.5"})

    r = rule({"s": {"x|all": ["a*", "*b"]}, "condition": "s"})
    assert match(r, {"x": "axxb"})
    assert not match(r, {"x": "axx"})


def test_condition_precedence_parentheses_quantifiers():
    r = rule({
        "a": {"x": 1},
        "b": {"x": 2},
        "sel_1": {"x": 3},
        "sel_2": {"x": 4},
        "condition": "not a and b or a",
    })
    # not a binds tightest, then and, then or.
    assert match(r, {"x": 2})
    assert match(r, {"x": 1})
    assert not match(r, {"x": 9})

    r = rule({
        "a": {"x": 1},
        "b": {"x": 2},
        "c": {"x": 3},
        "condition": "(a or b) and not c",
    })
    assert match(r, {"x": 1})
    assert match(r, {"x": 2})
    assert not match(r, {"x": 3})

    r = rule({
        "sel_1": {"x": [1, 2]},
        "sel_2": {"x": [2, 3]},
        "other": {"x": 3},
        "condition": "1 of sel_* and 2 OF THEM",
    })
    assert match(r, {"x": 2})
    assert match(r, {"x": 3})
    assert not match(r, {"x": 1})
    assert not match(r, {"x": 9})

    r = rule({
        "a": {"x": 1},
        "b": {"x": 2},
        "condition": "all of them",
    })
    assert match(r, {"x": 1}) is False


def test_validate_errors():
    with pytest.raises(RuleError):
        validate(rule({"s": {"x|bogus": "1"}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x|re": "["}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}, "condition": "s and"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}, "condition": "unknown"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}}))
    with pytest.raises(RuleError):
        match(rule({"s": {"x|bad": 1}, "condition": "s"}), {})


def test_run_without_threshold_and_order():
    r = rule({"s": {"x": 1}, "condition": "s"})
    events = [{"ts": 10, "x": 1}, {"ts": 11, "x": 2}, {"ts": 12, "x": 1}]
    assert run(r, events) == [
        {"title": "t", "ts": 10},
        {"title": "t", "ts": 12},
    ]


def test_run_threshold_sliding_window_and_reset():
    r = rule(
        {"s": {"service": "sshd"}, "condition": "s"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 5, "service": "sshd", "src": "b"},
        {"ts": 11, "service": "sshd", "src": "a"},  # 11-0 > 10, drops 0
        {"ts": 12, "service": "sshd"},
        {"ts": 12, "service": "sshd", "src": 7},
        {"ts": 15, "service": "sshd", "src": "b"},  # 15-5 <= 10 -> alert b
        {"ts": 21, "service": "sshd", "src": "a"},  # 21-11 <= 10 -> alert a
        {"ts": 22, "service": "sshd", "src": 7},    # 22-12 <= 10 -> alert key 7
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 15, "key": "b"},
        {"title": "t", "ts": 21, "key": "a"},
        {"title": "t", "ts": 22, "key": 7},
    ]


def test_run_threshold_reset_after_alert():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 5, "by": "k"},
    )
    events = [
        {"ts": 1, "x": 1, "k": "a"},
        {"ts": 2, "x": 1, "k": "a"},
        {"ts": 3, "x": 1, "k": "a"},
        {"ts": 4, "x": 1, "k": "a"},
        {"ts": 5, "x": 1, "k": "a"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 2, "key": "a"},
        {"title": "t", "ts": 4, "key": "a"},
    ]
