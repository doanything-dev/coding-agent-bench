import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


def sel(s, **extra):
    return rule({"a": s, "condition": "a"}, **extra)


# Selections

def test_equality_and_case_insensitivity():
    assert match(sel({"service": "sshd"}), {"service": "SSHD"})
    assert not match(sel({"service": "sshd"}), {"service": "cron"})
    assert not match(sel({"service": "sshd"}), {})


def test_and_of_fields_and_or_of_values():
    r = sel({"service": "sshd", "port": [22, "2222"]})
    assert match(r, {"service": "sshd", "port": 22})
    assert match(r, {"service": "sshd", "port": "2222"})
    assert match(r, {"service": "sshd", "port": 2222})
    assert not match(r, {"service": "sshd", "port": 23})


def test_all_modifier_values():
    assert match(sel({"msg|contains|all": ["a", "b"]}), {"msg": "xaybz"})
    assert not match(sel({"msg|contains|all": ["a", "b"]}), {"msg": "xay"})
    assert match(sel({"msg|all": ["a", "A"]}), {"msg": "a"})
    assert not match(sel({"msg|all": ["a", "b"]}), {"msg": "a"})


def test_list_of_dicts():
    r = sel([{"service": "sshd"}, {"service": "sudo"}])
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "SUDO"})
    assert not match(r, {"service": "cron"})


def test_modifiers():
    assert match(sel({"msg|contains": "Failed"}), {"msg": "x failed y"})
    assert match(sel({"src|startswith": ["10.", "192.168."]}), {"src": "192.168.1.1"})
    assert match(sel({"f|endswith": ".exe"}), {"f": "C:\\TOOL.EXE"})
    assert match(sel({"msg|re": "Fail.*ed"}), {"msg": "x Failed y"})
    assert not match(sel({"msg|re": "fail[a-z]+ed"}), {"msg": "x Failed y"})
    assert match(sel({"msg|re": "a.c"}), {"msg": "xxabcxx"})
    assert not match(sel({"msg|re": "^abc$"}), {"msg": "xabc"})


def test_wildcards_in_modifiers():
    assert match(sel({"msg": "fail*pass"}), {"msg": "FAIL -- PASS"})
    assert not match(sel({"msg": "fail*"}), {"msg": "x fail"})
    assert match(sel({"msg|startswith": "fail?*"}), {"msg": "fail? x"})
    assert match(sel({"msg|contains": "a*b"}), {"msg": "xx aa b"})
    assert match(sel({"msg|endswith": "a*b"}), {"msg": "x a b"})
    assert not match(sel({"msg|contains": "a*b"}), {"msg": "ba"})


def test_none_value():
    assert match(sel({"src": None}), {})
    assert match(sel({"src": None}), {"src": None})
    assert not match(sel({"src": None}), {"src": ""})
    assert not match(sel({"src": "x"}), {})
    assert match(sel({"src|contains": None}), {})
    assert not match(sel({"src|contains": None}), {"src": "abc"})
    assert match(sel({"src": ["x", None]}), {})
    assert match(sel({"src|all": [None]}), {})
    assert not match(sel({"src|all": [None, "x"]}), {})


def test_integer_comparison():
    assert match(sel({"port": "22"}), {"port": 22})
    assert match(sel({"port": 22}), {"port": "22"})
    assert match(sel({"port|startswith": 2}), {"port": 22})


# Conditions

def test_operator_precedence_and_parens():
    d = {
        "a": {"f": "a"},
        "b": {"f": "b"},
        "c": {"f": "c"},
    }
    assert match(rule({**d, "condition": "a or b and c"}), {"f": "a"})
    assert not match(rule({**d, "condition": "a or b and c"}), {"f": "b"})
    assert not match(rule({**d, "condition": "(a or b) and c"}), {"f": "c"})
    assert not match(rule({**d, "condition": "(a or b) and c"}), {"f": "a"})
    eb = {"f": "a"}
    assert match(rule({**d, "condition": "NOT a AND b"}), eb) is False
    assert match(rule({**d, "condition": "not not a"}), eb)
    assert match(rule({**d, "condition": "not (a or b)"}), {"f": "z"})


def test_of_patterns():
    r = rule({
        "sel_a": {"x": 1},
        "sel_b": {"y": 2},
        "sel_c": {"z": 3},
        "other": {"w": 4},
        "condition": "1 of sel_*",
    })
    assert match(r, {"x": 1, "y": 2})
    assert not match(r, {"w": 4})

    r_all = rule({
        "sel_a": {"x": 1},
        "sel_b": {"y": 2},
        "condition": "all of sel_*",
    })
    assert match(r_all, {"x": 1, "y": 2})
    assert not match(r_all, {"x": 1})

    r_them = rule({
        "a": {"x": 1},
        "b": {"y": 2},
        "condition": "all of them",
    })
    assert match(r_them, {"x": 1, "y": 2})
    assert not match(r_them, {"x": 1})

    r_n = rule({
        "a": {"x": 1},
        "b": {"y": 2},
        "c": {"z": 3},
        "condition": "2 of them",
    })
    assert match(r_n, {"x": 1, "y": 2})
    assert not match(r_n, {"x": 1})
    assert match(r_n, {"x": 1, "y": 2, "z": 3})


def test_validate_errors():
    validate(sel({"a|contains": "x"}))

    with pytest.raises(RuleError):
        validate(sel({"a|bogus": "x"}))
    with pytest.raises(RuleError):
        validate(sel({"a|re": "("}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "a and"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "missing"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}}))
    with pytest.raises(RuleError):
        match(rule({"a": {"x": 1}, "condition": "a and"}), {})
    with pytest.raises(RuleError):
        run(sel({"a|re": "["}), [])


# Running

def test_match_ignores_threshold():
    r = sel({"f": "x"}, threshold={"count": 5, "seconds": 60, "by": "f"})
    assert match(r, {"f": "x"})


def test_run_without_threshold():
    r = sel({"f": "x"})
    events = [
        {"ts": 1, "f": "x"},
        {"ts": 2, "f": "y"},
        {"ts": 2, "f": "X"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 2}]


def test_run_threshold():
    r = sel(
        {"service": "sshd"},
        threshold={"count": 3, "seconds": 60, "by": "src"},
    )
    events = [
        {"ts": 0, "service": "sshd", "src": "1"},
        {"ts": 10, "service": "sshd", "src": "1"},
        {"ts": 20, "service": "sshd", "src": "1"},  # alert: 20-0 <= 60
        {"ts": 30, "service": "sshd", "src": "1"},
        {"ts": 40, "service": "sshd", "src": "1"},
        {"ts": 100, "service": "sshd", "src": "1"},  # 100-30=70 > 60
        {"ts": 101, "service": "sshd", "src": "1"},
        {"ts": 102, "service": "sshd", "src": "1"},  # alert: 102-100 <= 60
        {"ts": 103, "service": "cron", "src": "1"},
        {"ts": 104, "service": "sshd"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 20, "key": "1"},
        {"title": "t", "ts": 102, "key": "1"},
    ]


def test_run_threshold_integer_key_preserved():
    r = sel(
        {"f": "x"},
        threshold={"count": 2, "seconds": 5, "by": "port"},
    )
    events = [
        {"ts": 0, "f": "x", "port": 22},
        {"ts": 1, "f": "x", "port": "22"},
        {"ts": 2, "f": "x", "port": 22},
    ]
    # 22 and "22" are distinct dict keys in this engine; first group alerts at ts 2.
    assert run(r, events) == [{"title": "t", "ts": 2, "key": 22}]


def test_run_threshold_boundary_inclusive():
    r = sel({"f": "x"}, threshold={"count": 2, "seconds": 10, "by": "k"})
    assert run(r, [{"ts": 0, "f": "x", "k": "a"}, {"ts": 10, "f": "x", "k": "a"}]) == [
        {"title": "t", "ts": 10, "key": "a"}
    ]
    assert run(r, [{"ts": 0, "f": "x", "k": "a"}, {"ts": 11, "f": "x", "k": "a"}]) == []
