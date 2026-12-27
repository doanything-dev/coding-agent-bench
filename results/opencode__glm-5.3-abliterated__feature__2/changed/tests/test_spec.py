import pytest

from rules import RuleError, match, run, validate


def rule(sel, condition, **extra):
    r = {"title": "t", "detection": dict(sel, condition=condition)}
    r.update(extra)
    return r


def test_modifiers_and_case():
    r = rule(
        {"s": {"msg|contains": "failed", "src|startswith": "10.", "host|endswith": ".local", "user|re": "Adm.n"}},
        "s",
    )
    assert match(r, {"msg": "Login FAILED", "src": "10.1.2.3", "host": "x.local", "user": "Admin"})
    assert not match(r, {"msg": "ok", "src": "10.1.2.3", "host": "x.local", "user": "Admin"})
    assert not match(r, {"msg": "failed", "src": "10.1", "host": "x.local", "user": "admin"})


def test_type_coercion_and_lists():
    r = rule({"s": {"port": ["22", 443]}}, "s")
    assert match(r, {"port": 22})
    assert match(r, {"port": "443"})
    assert not match(r, {"port": 80})


def test_all_values():
    r = rule({"s": {"msg|contains|all": ["one", "two"]}}, "s")
    assert match(r, {"msg": "one two"})
    assert not match(r, {"msg": "one"})


def test_wildcards():
    r = rule({"s": {"msg|contains": "fail*pass", "user": "a*c"}}, "s")
    assert match(r, {"msg": "x failZZpass y", "user": "ac"})
    assert match(r, {"msg": "failpass", "user": "abc"})
    assert not match(r, {"msg": "passfail", "user": "abc"})
    r2 = rule({"s": {"x|startswith": "a*b"}}, "s")
    assert match(r2, {"x": "a---b---"})
    assert not match(r2, {"x": "zab"})


def test_none_matching():
    r = rule({"s": {"x": None}}, "s")
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})
    r2 = rule({"s": {"x": "None"}}, "s")
    assert not match(r2, {"x": None})
    assert not match(r2, {})


def test_list_selection():
    r = rule({"s": [{"a": 1}, {"b": 2}]}, "s")
    assert match(r, {"a": 1})
    assert match(r, {"b": 2})
    assert not match(r, {"a": 3})


def test_conditions_precedence_and_case():
    r = rule({"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}}, "a or b and not c")
    assert match(r, {"x": 1, "y": 0, "z": 3})
    assert not match(r, {"x": 0, "y": 2, "z": 3})
    assert match(r, {"x": 0, "y": 2, "z": 0})
    r2 = rule({"a": {"x": 1}, "b": {"y": 2}}, "NOT a AND b")
    assert match(r2, {"x": 0, "y": 2})


def test_of_patterns():
    r = rule(
        {"sel_a": {"x": 1}, "sel_b": {"y": 1}, "other": {"z": 1}},
        "1 of sel_* and not all of sel_*",
    )
    assert match(r, {"x": 1})
    assert not match(r, {"x": 1, "y": 1})
    r3 = rule({"a": {"x": 1}, "b": {"y": 2}}, "2 of them")
    assert match(r3, {"x": 1, "y": 2})
    assert not match(r3, {"x": 1})


def test_validation_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x|bogus": 1}, "condition": "a"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x|re": "("}, "condition": "a"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": 1}, "condition": "a and"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": 1}, "condition": "b"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": 1}}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": 1}, "condition": "1 of nope_*"}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"a": {"x": 1}, "condition": "missing"}}, {})


def test_run_without_threshold():
    r = rule({"s": {"x": 1}}, "s")
    events = [{"ts": 1, "x": 1}, {"ts": 2, "x": 0}, {"ts": 3, "x": 1}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_threshold():
    r = rule(
        {"s": {"msg": "fail"}},
        "s",
        threshold={"count": 3, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 0, "src": "a", "msg": "fail"},
        {"ts": 5, "src": "b", "msg": "fail"},
        {"ts": 6, "src": "a", "msg": "fail"},
        {"ts": 7, "msg": "fail"},
        {"ts": 9, "src": "a", "msg": "fail"},
        {"ts": 12, "src": "a", "msg": "fail"},
        {"ts": 13, "src": "a", "msg": "fail"},
    ]
    # a: ts 0,6,9 -> alert at 9 (9-0<=10), reset; 12,13 only 2
    res = run(r, events)
    assert res == [{"title": "t", "ts": 9, "key": "a"}]


def test_threshold_window_expiry():
    r = rule({"s": {"msg": "fail"}}, "s", threshold={"count": 2, "seconds": 5, "by": "src"})
    events = [
        {"ts": 0, "src": 1, "msg": "fail"},
        {"ts": 6, "src": 1, "msg": "fail"},
        {"ts": 7, "src": 1, "msg": "fail"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 7, "key": 1}]
