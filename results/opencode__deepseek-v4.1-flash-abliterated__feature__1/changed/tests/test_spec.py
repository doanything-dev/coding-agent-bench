import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "test", "detection": detection}
    r.update(extra)
    return r


def test_modifiers_and_case():
    r = rule({"sel": {"msg|contains": "failed password", "src|startswith": "10.",
                       "dst|endswith": ":22", "user|re": "^Adm.n$"},
              "condition": "sel"})
    event = {"msg": "Login Failed Password here", "src": "10.1.2.3",
             "dst": "host:22", "user": "Admin"}
    assert match(r, event)
    assert not match(r, dict(event, user="admin"))  # re is case-sensitive
    assert match(rule({"s": {"x|contains": "ABC"}, "condition": "s"}), {"x": "xxabcxx"})


def test_lists_and_all():
    r = rule({"s": {"x": [1, "2"], "y|startswith|all": ["a", "ab"]}, "condition": "s"})
    assert match(r, {"x": 2, "y": "abc"})
    assert not match(r, {"x": "2", "y": "ac"})
    r2 = rule({"s": {"x|startswith|all": ["a", "ab"]}, "condition": "s"})
    assert match(r2, {"x": "abc"})
    assert not match(r2, {"x": "a"})


def test_list_of_selections():
    r = rule({"s": [{"a": 1}, {"b": "x"}], "condition": "s"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "x"})
    assert not match(r, {"a": "2", "b": "y"})


def test_wildcards():
    assert match(rule({"s": {"x": "a*b"}, "condition": "s"}), {"x": "aXYZb"})
    assert match(rule({"s": {"x": "a*b"}, "condition": "s"}), {"x": "ab"})
    assert not match(rule({"s": {"x": "a*b"}, "condition": "s"}), {"x": "ac"})
    assert match(rule({"s": {"x|startswith": "a*c"}, "condition": "s"}), {"x": "abbbc-rest"})
    assert match(rule({"s": {"x|endswith": "a*c"}, "condition": "s"}), {"x": "rest-abbbc"})
    assert match(rule({"s": {"x|contains": "a*c"}, "condition": "s"}), {"x": "zzabbbczz"})
    # Regex '*' is not a wildcard when re is used
    assert match(rule({"s": {"x|re": "a.*b"}, "condition": "s"}), {"x": "axxb"})
    assert match(rule({"s": {"x|re": "^a*b$"}, "condition": "s"}), {"x": "aaab"})
    assert not match(rule({"s": {"x|re": "^a*b$"}, "condition": "s"}), {"x": "a*b"})


def test_none_and_missing():
    r = rule({"s": {"x": None}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})
    assert not match(r, {"x": "None"})
    assert not match(rule({"s": {"x": ""}, "condition": "s"}), {})
    assert match(rule({"s": {"x": ""}, "condition": "s"}), {"x": ""})


def test_condition_precedence_and_parens():
    # a or b and c => a or (b and c)
    r = rule({"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3},
              "condition": "a OR b AnD c"})
    assert match(r, {"x": 1})
    assert not match(r, {"y": 2})
    assert match(r, {"y": 2, "z": 3})
    # not binds tighter than and
    r2 = rule({"a": {"x": 1}, "b": {"y": 2},
               "condition": "NOT a AND b"})
    assert match(r2, {"y": 2})
    assert not match(r2, {"x": 1, "y": 2})
    r3 = rule({"a": {"x": 1}, "b": {"y": 2},
               "condition": "(a or b) and not (a and b)"})
    assert match(r3, {"x": 1})
    assert not match(r3, {"x": 1, "y": 2})


def test_quantifiers():
    r = rule({"sel_a": {"x|startswith": "a"}, "sel_b": {"x|startswith": "a"},
              "other": {"y": 1},
              "condition": "1 of sel_*"})
    assert match(r, {"x": "apple"})
    assert not match(r, {"y": 1})
    r2 = rule({"sel_a": {"x": 1}, "sel_b": {"y": 1}, "sel_c": {"z": 1},
               "condition": "2 of them"})
    assert match(r2, {"x": 1, "y": 1})
    assert not match(r2, {"x": 1})
    r3 = rule({"sel_a": {"x": 1}, "sel_b": {"y": 1},
               "condition": "all of them"})
    assert match(r3, {"x": 1, "y": 1})
    assert not match(r3, {"x": 1})


def test_validate_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x|bogus": 1}, "condition": "s"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x|re": "("}, "condition": "s"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x": 1}, "condition": "s and"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x": 1}, "condition": "nope"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x": 1}}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"x": 1}, "condition": "1 of zz_*"}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"s": {"x": 1}, "condition": "s and"}}, {})
    with pytest.raises(RuleError):
        run({"title": "t", "detection": {"s": {"x|re": "["}, "condition": "s"}}, [])


def test_run_no_threshold_order():
    r = rule({"s": {"x": 1}, "condition": "s"})
    events = [{"x": 1, "ts": 5}, {"x": 2, "ts": 6}, {"x": "1", "ts": 7}]
    assert run(r, events) == [{"title": "test", "ts": 5}, {"title": "test", "ts": 7}]


def test_run_threshold():
    r = rule({"s": {"x": 1}, "condition": "s"},
             threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"x": 1, "ts": 0, "src": "a"},
        {"x": 1, "ts": 10, "src": "a"},
        {"x": 1, "ts": 20, "src": "b"},
        {"x": 1, "ts": 30, "src": "a"},  # completes alert for a at 30
        {"x": 1, "ts": 40, "src": "a"},  # group a reset
        {"x": 1, "ts": 50, "src": "b"},
        {"x": 1, "ts": 60, "src": "b"},  # 20,50,60 within 60 -> alert b at 60
        {"x": 1, "ts": 70, "src": "a"},
        {"x": 1, "ts": 80, "src": "a"},  # 40,70,80 span 40 -> alert a at 80
    ]
    assert run(r, events) == [
        {"title": "test", "ts": 30, "key": "a"},
        {"title": "test", "ts": 60, "key": "b"},
        {"title": "test", "ts": 80, "key": "a"},
    ]


def test_run_threshold_window_and_missing_by():
    r = rule({"s": {"x": 1}, "condition": "s"},
             threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"x": 1, "ts": 0, "src": "a"},
        {"x": 1, "ts": 1},  # no src ignored
        {"x": 1, "ts": 11, "src": "a"},  # 11 - 0 > 10, old dropped
        {"x": 1, "ts": 21, "src": "a"},  # 21 - 11 == 10 -> alert
        {"x": 1, "ts": 30, "src": "a"},
    ]
    assert run(r, events) == [{"title": "test", "ts": 21, "key": "a"}]
    # Key keeps its original type
    r2 = rule({"s": {"x": 1}, "condition": "s"},
              threshold={"count": 1, "seconds": 5, "by": "src"})
    assert run(r2, [{"x": 1, "ts": 1, "src": 22}]) == [
        {"title": "test", "ts": 1, "key": 22}
    ]
