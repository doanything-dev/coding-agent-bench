import pytest
from rules import RuleError, match, run, validate


def rule(sel, cond, **extra):
    r = {"title": "t", "detection": {"sel": sel, "condition": cond}}
    r.update(extra)
    return r


def test_modifiers_and_case():
    cases = [
        ({"msg|contains": "failed"}, {"msg": "Login FAILED password"}, True),
        ({"msg|contains": "failed"}, {"msg": "ok"}, False),
        ({"src|startswith": ["10.", "192.168."]}, {"src": "192.168.1.1"}, True),
        ({"src|endswith": ".exe"}, {"src": "A.EXE"}, True),
        ({"msg|re": "Fail\\d+"}, {"msg": "xxFail12"}, True),
        ({"msg|re": "Fail\\d+"}, {"msg": "xxfail12"}, False),
        ({"msg|re": "^Fail$"}, {"msg": "Fail"}, True),
        ({"msg|re": "^Fail$"}, {"msg": "xFail"}, False),
        ({"port": 22}, {"port": "22"}, True),
        ({"port": "22"}, {"port": 22}, True),
    ]
    for sel, ev, expected in cases:
        assert match(rule(sel, "sel"), ev) is expected, (sel, ev)


def test_none():
    assert match(rule({"x": None}, "sel"), {})
    assert match(rule({"x": None}, "sel"), {"x": None})
    assert not match(rule({"x": None}, "sel"), {"x": ""})
    assert not match(rule({"x": "a"}, "sel"), {})
    assert match(rule({"x": ""}, "sel"), {"x": ""})


def test_all_and_lists():
    r = rule({"x|contains|all": ["a", "b"]}, "sel")
    assert match(r, {"x": "ab"})
    assert match(r, {"x": "xxBxxA"})
    assert not match(r, {"x": "a"})
    r = rule({"x|all": ["a", "A"]}, "sel")
    assert match(r, {"x": "A"})
    r = rule({"x": ["a", "b"]}, "sel")
    assert match(r, {"x": "b"})
    assert not match(r, {"x": "c"})
    r = {"title": "t", "detection": {"sel": [{"a": 1}, {"b": 2}], "condition": "sel"}}
    assert match(r, {"b": 2})
    assert not match(r, {"a": 2})


def test_wildcards():
    assert match(rule({"msg": "fail*"}, "sel"), {"msg": "FAILED login"})
    assert match(rule({"msg|contains": "a*b"}, "sel"), {"msg": "xxaYYbzz"})
    assert match(rule({"msg|startswith": "a*b"}, "sel"), {"msg": "aZZbmore"})
    assert not match(rule({"msg|endswith": "a*b"}, "sel"), {"msg": "aZZbm"})
    assert match(rule({"msg|endswith": "a*b"}, "sel"), {"msg": "maZZb"})
    assert match(rule({"msg|contains": "user*logs in"}, "sel"), {"msg": "User a.b logs in now"})
    assert match(rule({"msg|re": "user*"}, "sel"), {"msg": "use"})
    assert not match(rule({"msg|re": "user*"}, "sel"), {"msg": "usEr"})


def test_conditions():
    base = {
        "title": "t",
        "detection": {
            "fail": {"service": "sshd"},
            "internal": {"src|startswith": ["10."]},
            "sel_a": {"x": "1"},
            "sel_b": {"x": "2"},
            "sel_c": {"x": "3"},
            "condition": "fail and not internal or sel_b",
        },
    }
    assert match(base, {"service": "sshd", "src": "1.1.1.1"})
    assert not match(base, {"service": "sshd", "src": "10.0.0.1"})
    assert match(base, {"service": "sshd", "src": "10.0.0.1", "x": "2"})
    assert match(base, {"service": "cron", "x": "2"})

    for cond, ev, expected in [
        ("not fail and internal", {"service": "sshd", "src": "10.1"}, False),
        ("(fail or sel_a) and internal", {"service": "sshd", "src": "10.1"}, True),
        ("fail OR (sel_a AND internal)", {"x": "1", "src": "10.1"}, True),
        ("1 of sel_*", {"x": "3"}, True),
        ("2 of sel_*", {"x": "3"}, False),
        ("2 of sel_*", {"x": "1"}, False),
        ("all of them", {"service": "sshd", "src": "10.1", "x": "3"}, False),
        ("2 of them", {"service": "sshd", "src": "10.1", "x": "3"}, True),
        ("3 of them", {"service": "sshd", "src": "10.1", "x": "3"}, True), ("4 of them", {"service": "sshd", "src": "10.1", "x": "3"}, False),
        ("2 of sel_*", {"x": "1"}, False),
        ("NOT fail", {"service": "cron"}, True),
    ]:
        r = dict(base)
        r["detection"] = dict(base["detection"], condition=cond)
        assert match(r, ev) is expected, cond


@pytest.mark.parametrize("bad", [
    {"title": "t", "detection": {"s": {"x|bogus": "a"}, "condition": "s"}},
    {"title": "t", "detection": {"s": {"x|re": "("}, "condition": "s"}},
    {"title": "t", "detection": {"s": {"x": "a"}, "condition": "s and"}},
    {"title": "t", "detection": {"s": {"x": "a"}, "condition": "s and (t"}},
    {"title": "t", "detection": {"s": {"x": "a"}, "condition": "unknown"}},
    {"title": "t", "detection": {"s": {"x": "a"}, "condition": "1 of nope_*"}},
    {"title": "t", "detection": {"s": {"x": "a"}, "condition": ""}},
    {"title": "t", "detection": {"s": {"x": "a"}}},
])
def test_validate_errors(bad):
    with pytest.raises(RuleError):
        validate(bad)
    with pytest.raises(RuleError):
        match(bad, {"x": "a"})
    with pytest.raises(RuleError):
        run(bad, [])


def test_run_no_threshold():
    r = rule({"x": "a"}, "sel")
    events = [{"x": "a", "ts": 1}, {"x": "b", "ts": 2}, {"x": "a", "ts": 3}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_threshold():
    r = rule({"x": "a"}, "sel", threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"x": "a", "ts": 1, "src": "10.0.0.1"},
        {"x": "a", "ts": 5, "src": "10.0.0.2"},
        {"x": "b", "ts": 6, "src": "10.0.0.1"},
        {"x": "a", "ts": 11, "src": "10.0.0.1"},  # 11-1=10 ok -> alert
        {"x": "a", "ts": 12, "src": "10.0.0.1"},
        {"x": "a", "ts": 30, "src": "10.0.0.1"},  # 30-12=18 > 10 -> no
        {"x": "a", "ts": 40, "src": "10.0.0.1"},  # 40-30=10 -> alert
        {"x": "a", "ts": 41},  # missing by ignored
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 11, "key": "10.0.0.1"},
        {"title": "t", "ts": 40, "key": "10.0.0.1"},
    ]


def test_run_threshold_int_key():
    r = rule({"x": "a"}, "sel", threshold={"count": 1, "seconds": 0, "by": "src"})
    events = [{"x": "a", "ts": 1, "src": 22}]
    assert run(r, events) == [{"title": "t", "ts": 1, "key": 22}]
    assert match(r, {"x": "b"}) is False
