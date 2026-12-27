import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


def test_selection_basics():
    r = rule({"s": {"service": "sshd", "port": 22}, "condition": "s"})
    assert match(r, {"service": "SSHD", "port": "22"})
    assert not match(r, {"service": "sshd", "port": 23})


def test_modifiers_and_wildcards():
    r = rule({"s": {"msg|contains": "failed *word", "src|startswith": ["10.", "192.168."], "dst|endswith": "d"}, "condition": "s"})
    assert match(r, {"msg": "x FAILED password y", "src": "10.1.1.1", "dst": "end"})
    assert not match(r, {"msg": "failedword", "src": "10.1.1.1", "dst": "end"})


def test_re_and_all():
    r = rule({"s": {"msg|re": "^Failed", "src|contains|all": ["a", "b"]}, "condition": "s"})
    assert match(r, {"msg": "Failed password", "src": "xaybz"})
    assert not match(r, {"msg": "failed password", "src": "xaybz"})
    assert not match(r, {"msg": "Failed", "src": "a"})


def test_list_selection_or():
    r = rule({"s": [{"a": 1}, {"b": 2}], "condition": "s"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": 2})
    assert not match(r, {"a": 2})


def test_none_and_missing():
    r = rule({"s": {"a": None}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"a": None})
    assert not match(r, {"a": ""})
    r2 = rule({"s": {"a": ""}, "condition": "s"})
    assert match(r2, {"a": ""})
    assert not match(r2, {})


def test_conditions_precedence_and_parens():
    r = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}, "condition": "not a and b or c"})
    assert match(r, {"y": 1})
    assert match(r, {"z": 1})
    assert match(r, {"x": 1, "y": 1, "z": 1})
    assert not match(r, {"x": 1, "y": 1})
    r2 = rule({"a": {"x": 1}, "b": {"y": 1}, "condition": "not (a AND b)"})
    assert match(r2, {"x": 1})
    assert not match(r2, {"x": 1, "y": 1})


def test_quantifiers():
    r = rule({
        "sel_a": {"a": 1},
        "sel_b": {"b": 1},
        "other": {"c": 1},
        "condition": "1 of sel_* and not all of them",
    })
    assert match(r, {"a": 1})
    assert not match(r, {"a": 1, "b": 1, "c": 1})
    assert not match(r, {"c": 1})
    r2 = rule({"a": {"x": 1}, "b": {"y": 1}, "condition": "2 of them"})
    assert match(r2, {"x": 1, "y": 1})
    assert not match(r2, {"x": 1})


def test_validation_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a": 1}}})
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|bad": 1}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|re": "("}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "s and"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "nope"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "1 of zzz*"}))
    with pytest.raises(RuleError):
        match(rule({"s": {"a": 1}, "condition": "nope"}), {})
    with pytest.raises(RuleError):
        run(rule({"s": {"a": 1}, "condition": "nope"}), [])


def test_run_without_threshold():
    r = rule({"s": {"a": 1}, "condition": "s"})
    events = [{"ts": 1, "a": 1}, {"ts": 2, "a": 2}, {"ts": 3, "a": "1"}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_threshold():
    r = rule(
        {"s": {"a": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 0, "a": 1, "src": "x"},
        {"ts": 5, "a": 1, "src": "x"},
        {"ts": 6, "a": 1},
        {"ts": 8, "a": 1, "src": "x"},
        {"ts": 18, "a": 1, "src": "x"},
        {"ts": 19, "a": 1, "src": "y"},
        {"ts": 20, "a": 1, "src": "y"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 5, "key": "x"},
        {"title": "t", "ts": 18, "key": "x"},
        {"title": "t", "ts": 20, "key": "y"},
    ]
