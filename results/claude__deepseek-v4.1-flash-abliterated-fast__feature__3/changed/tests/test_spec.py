import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    return {"title": "t", "detection": detection, **extra}


# --- Selections -----------------------------------------------------------


def test_basic_modifiers_case_insensitive():
    r = rule(
        {
            "contains": {"msg|contains": "Failed Password"},
            "condition": "contains",
        }
    )
    assert match(r, {"msg": "x failed password y"})
    assert not match(r, {"msg": "failed passw"})
    assert match(rule({"s": {"src|startswith": "10."}, "condition": "s"}), {"src": "10.1.2.3"})
    assert not match(rule({"s": {"src|startswith": "10."}, "condition": "s"}), {"src": "x10."})
    assert match(rule({"s": {"host|endswith": "COM"}, "condition": "s"}), {"host": "a.com"})
    assert match(rule({"s": {"service": "SSHD"}, "condition": "s"}), {"service": "sshd"})
    assert match(rule({"s": {"service": "sshd"}, "condition": "s"}), {"service": "SSHD"})


def test_key_demo():
    r = rule(
        {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        }
    )
    assert match(r, {"service": "sshd", "msg": "Failed password for x", "src": "8.8.8.8"})
    assert not match(r, {"service": "sshd", "msg": "Failed password for x", "src": "10.0.0.1"})
    assert not match(r, {"service": "cron", "msg": "Failed password for x", "src": "8.8.8.8"})


def test_list_of_dicts_or():
    r = rule({"s": [{"a": 1}, {"b": 2}], "condition": "s"})
    assert match(r, {"a": 1})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": 2, "b": 3})


def test_all_modifier():
    r = rule({"s": {"msg|contains|all": ["foo", "bar"]}, "condition": "s"})
    assert match(r, {"msg": "bar then foo"})
    assert not match(r, {"msg": "foo only"})

    r2 = rule({"s": {"a|all": ["x", "y"]}, "condition": "s"})
    assert not match(r2, {"a": "x"})  # equality for both => cannot be both


def test_all_modifier_with_re_list():
    r = rule({"s": {"msg|re|all": ["foo", "bar"]}, "condition": "s"})
    assert match(r, {"msg": "barfoo"})
    assert not match(r, {"msg": "foo"})


def test_int_string_compare():
    r = rule({"s": {"port": 22}, "condition": "s"})
    assert match(r, {"port": "22"})
    assert match(r, {"port": 22})
    assert match(rule({"s": {"port": "22"}, "condition": "s"}), {"port": 22})


def test_re_case_sensitive_search():
    r = rule({"s": {"msg|re": "Fail.*word"}, "condition": "s"})
    assert match(r, {"msg": "xx Failabcword yy"})
    assert not match(r, {"msg": "xx failabcword yy"})
    r2 = rule({"s": {"msg|re": "^abc$"}, "condition": "s"})
    assert match(r2, {"msg": "abc"})
    assert not match(r2, {"msg": "xabc"})


def test_wildcards():
    r = rule({"s": {"msg": "a*c"}, "condition": "s"})
    assert match(r, {"msg": "ac"})
    assert match(r, {"msg": "abc"})
    assert match(r, {"msg": "abbbbc"})
    assert not match(r, {"msg": "abcd"})

    r2 = rule({"s": {"msg|contains": "a*b"}, "condition": "s"})
    assert match(r2, {"msg": "xx aYYYb zz"})

    r3 = rule({"s": {"msg|startswith": "a*b"}, "condition": "s"})
    assert match(r3, {"msg": "ab"})
    assert match(r3, {"msg": "axxxb z"})
    assert not match(r3, {"msg": "z axb"})

    r4 = rule({"s": {"msg|endswith": "a*b"}, "condition": "s"})
    assert match(r4, {"msg": "z axxxb"})
    assert not match(r4, {"msg": "z axxxb q"})

    # No escape for *
    r5 = rule({"s": {"msg": "a\\*b"}, "condition": "s"})
    assert match(r5, {"msg": "a\\xyzb"})


def test_none_and_missing():
    r = rule({"s": {"a": None}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"a": None})
    assert not match(r, {"a": ""})

    r2 = rule({"s": {"a": ["x", None]}, "condition": "s"})
    assert match(r2, {})
    assert match(r2, {"a": "x"})
    assert not match(r2, {"a": "y"})

    r3 = rule({"s": {"a|contains": "x"}, "condition": "s"})
    assert not match(r3, {})
    assert not match(r3, {"a": None})


def test_empty_string_not_none():
    assert not match(rule({"s": {"a": None}, "condition": "s"}), {"a": ""})
    assert match(rule({"s": {"a": ""}, "condition": "s"}), {"a": ""})
    assert not match(rule({"s": {"a": ""}, "condition": "s"}), {})


# --- Conditions -----------------------------------------------------------


def test_precedence_and_parens():
    r = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "c": {"x": 3},
            "condition": "not a and b or c",
        }
    )
    # not a and b -> (not a) and b
    assert match(r, {"x": 2})  # not a, b -> True
    assert match(r, {"x": 3})  # c -> True
    assert not match(r, {"x": 1})  # a true -> not a false, c false

    r2 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "condition": "NOT a OR b",
        }
    )
    assert match(r2, {"x": 2})
    assert match(r2, {"x": 9})  # not a is true
    assert not match(r2, {"x": 1})  # a true, b false

    r3 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "condition": "(a or b) and not a",
        }
    )
    assert match(r3, {"x": 2})
    assert not match(r3, {"x": 1})


def test_select_of():
    r = rule(
        {
            "sel_a": {"x": 1},
            "sel_b": {"y": 2},
            "other": {"z": 3},
            "condition": "1 of sel_*",
        }
    )
    assert match(r, {"x": 1})
    assert match(r, {"y": 2})
    assert not match(r, {"z": 3})
    assert not match(r, {})

    r2 = rule(
        {
            "sel_a": {"x": 1},
            "sel_b": {"y": 2},
            "other": {"z": 3},
            "condition": "all of sel_*",
        }
    )
    assert match(r2, {"x": 1, "y": 2})
    assert not match(r2, {"x": 1, "z": 3})

    r3 = rule(
        {
            "a": {"x": 1},
            "b": {"y": 2},
            "condition": "2 of them",
        }
    )
    assert match(r3, {"x": 1, "y": 2})
    assert not match(r3, {"x": 1})

    r4 = rule(
        {
            "a": {"x": 1},
            "b": {"y": 2},
            "condition": "all of them",
        }
    )
    assert match(r4, {"x": 1, "y": 2})
    assert not match(r4, {"x": 1})


def test_case_insensitive_operators_selection_case_sensitive():
    r = rule({"Ab": {"x": 1}, "condition": "ab"})
    with pytest.raises(RuleError):
        validate(r)
    r2 = rule({"Ab": {"x": 1}, "condition": "Ab"})
    validate(r2)
    assert match(r2, {"x": 1})


# --- Validation -----------------------------------------------------------


def test_validate_errors():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|bogus": "x"}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|re": "("}, "condition": "s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "x"}, "condition": "s and"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "x"}, "condition": "(s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "x"}, "condition": "missing"}))
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a": "x"}}})
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "x"}, "condition": "1 of nomatch_*"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "x"}, "condition": ""}))
    with pytest.raises(RuleError):
        match(rule({"s": {"a|bogus": "x"}, "condition": "s"}), {})
    with pytest.raises(RuleError):
        run(rule({"s": {"a|bogus": "x"}, "condition": "s"}), [])


# --- Running --------------------------------------------------------------


def test_run_without_threshold():
    r = {
        "title": "SSH",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
    }
    events = [
        {"service": "sshd", "ts": 1},
        {"service": "cron", "ts": 2},
        {"service": "sshd", "ts": 3},
    ]
    assert run(r, events) == [
        {"title": "SSH", "ts": 1},
        {"title": "SSH", "ts": 3},
    ]


def test_threshold_basic():
    r = {
        "title": "brute",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 3, "seconds": 10, "by": "src"},
    }
    events = [
        {"service": "sshd", "src": "1.1.1.1", "ts": 0},
        {"service": "sshd", "src": "1.1.1.1", "ts": 5},
        {"service": "sshd", "src": "1.1.1.1", "ts": 10},
        {"service": "sshd", "src": "1.1.1.1", "ts": 11},
        {"service": "sshd", "src": "1.1.1.1", "ts": 12},
        {"service": "sshd", "src": "1.1.1.1", "ts": 13},
    ]
    # 0,5,10 -> alert at 10 (10-0<=10); reset; 11,12,13 -> alert at 13
    assert run(r, events) == [
        {"title": "brute", "ts": 10, "key": "1.1.1.1"},
        {"title": "brute", "ts": 13, "key": "1.1.1.1"},
    ]


def test_threshold_window_expires():
    r = {
        "title": "brute",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 5, "by": "src"},
    }
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "a", "ts": 6},
        {"service": "sshd", "src": "a", "ts": 7},
    ]
    assert run(r, events) == [{"title": "brute", "ts": 7, "key": "a"}]


def test_threshold_groups_and_missing_field():
    r = {
        "title": "brute",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [
        {"service": "sshd", "src": 22, "ts": 0},
        {"service": "sshd", "src": "22", "ts": 1},
        {"service": "sshd", "ts": 2},
        {"service": "sshd", "src": "22", "ts": 3},
        {"service": "cron", "src": 22, "ts": 4},
    ]
    # 22 int and "22" str are distinct group keys (raw value used in alert)
    assert run(r, events) == [{"title": "brute", "ts": 3, "key": "22"}]


def test_threshold_int_key_preserved():
    r = {
        "title": "brute",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [
        {"service": "sshd", "src": 22, "ts": 0},
        {"service": "sshd", "src": 22, "ts": 1},
    ]
    assert run(r, events) == [{"title": "brute", "ts": 1, "key": 22}]


def test_threshold_invalid_not_used_by_match():
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 0, "seconds": -1, "by": "src"},
    }
    assert match(r, {"service": "sshd"})
