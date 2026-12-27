import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


# --- Selections ---------------------------------------------------------


def test_equality_and_string_coercion():
    r = rule({"s": {"port": 22}, "condition": "s"})
    assert match(r, {"port": 22})
    assert match(r, {"port": "22"})
    assert not match(r, {"port": 23})
    assert not match(r, {})


def test_case_insensitive_equality_and_modifiers():
    assert match(rule({"s": {"a": "SSHD"}, "condition": "s"}), {"a": "sshd"})
    assert match(
        rule({"s": {"a|contains": "FAILED"}, "condition": "s"}),
        {"a": "Login FAILED for user"},
    )
    assert match(
        rule({"s": {"a|startswith": "SSH"}, "condition": "s"}),
        {"a": "sshd"},
    )
    assert match(
        rule({"s": {"a|endswith": "word"}, "condition": "s"}),
        {"a": "password"},
    )
    assert not match(
        rule({"s": {"a|endswith": "pass"}, "condition": "s"}),
        {"a": "password"},
    )
    assert not match(
        rule({"s": {"a|startswith": "word"}, "condition": "s"}),
        {"a": "password"},
    )


def test_re_is_case_sensitive_search():
    r = rule({"s": {"a|re": "Failed"}, "condition": "s"})
    assert match(r, {"a": "xx Failed password"})
    assert not match(r, {"a": "xx failed password"})
    r2 = rule({"s": {"a|re": "^a.c$"}, "condition": "s"})
    assert match(r2, {"a": "abc"})
    assert not match(r2, {"a": "xabc"})


def test_re_invalid():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|re": "("}, "condition": "s"}))
    with pytest.raises(RuleError):
        match(rule({"s": {"a|re": "["}, "condition": "s"}), {})


def test_lists_or_and_all():
    r = rule({"s": {"a": ["x", "y"]}, "condition": "s"})
    assert match(r, {"a": "x"})
    assert match(r, {"a": "y"})
    assert not match(r, {"a": "z"})

    r_all = rule({"s": {"a|contains|all": ["foo", "bar"]}, "condition": "s"})
    assert match(r_all, {"a": "bar foo"})
    assert not match(r_all, {"a": "foo only"})

    r_plain_all = rule({"s": {"a|all": ["x", "Y"]}, "condition": "s"})
    assert not match(r_plain_all, {"a": "x"})
    # equality list both must equal same value -> impossible for distinct values
    assert not match(r_plain_all, {"a": "X"})

    r_same = rule({"s": {"a|all": ["x", "X"]}, "condition": "s"})
    assert match(r_same, {"a": "x"})


def test_selection_list():
    r = rule(
        {
            "s": [{"a": "1"}, {"b|startswith": "2"}],
            "condition": "s",
        }
    )
    assert match(r, {"a": 1})
    assert match(r, {"b": 22})
    assert not match(r, {"a": 2, "b": 1})


def test_wildcards():
    r = rule({"s": {"a|contains": "a*b"}, "condition": "s"})
    assert match(r, {"a": "xxaYYYbz"})
    assert match(r, {"a": "ab"})
    assert not match(r, {"a": "ac"})
    assert not match(r, {"a": "xb"})

    r2 = rule({"s": {"a": "a*b"}, "condition": "s"})
    assert match(r2, {"a": "a123b"})
    assert not match(r2, {"a": "a123bX"})

    r3 = rule({"s": {"a|endswith": "x*y"}, "condition": "s"})
    assert match(r3, {"a": "foo xZZZy"})
    assert not match(r3, {"a": "foo xZZZ"})

    r4 = rule({"s": {"a|startswith": "x*"}, "condition": "s"})
    assert match(r4, {"a": "xyz"})
    assert not match(r4, {"a": "yx"})

    # literal other chars
    r5 = rule({"s": {"a|contains": "a.b"}, "condition": "s"})
    assert match(r5, {"a": "a.b"})
    assert not match(r5, {"a": "axb"})

    # no escape for '*'
    r6 = rule({"s": {"a|re": "a.*b"}, "condition": "s"})
    assert match(r6, {"a": "aXXb"})
    assert match(r6, {"a": "ab"})
    assert not match(r6, {"a": "*b"})


def test_none_matching():
    r = rule({"s": {"a": None}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"a": None})
    assert not match(r, {"a": ""})
    assert not match(r, {"a": "None"})

    r2 = rule({"s": {"a": "x"}, "condition": "s"})
    assert not match(r2, {})
    assert not match(r2, {"a": None})

    r3 = rule({"s": {"a": [None, "x"]}, "condition": "s"})
    assert match(r3, {})
    assert match(r3, {"a": "X"})
    assert not match(r3, {"a": "y"})


def test_unknown_modifier():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|nope": "x"}, "condition": "s"}))
    with pytest.raises(RuleError):
        match(rule({"s": {"a|nope": "x"}, "condition": "s"}), {})


# --- Conditions ---------------------------------------------------------


def test_precedence_and_parentheses():
    r = rule(
        {
            "a": {"x": 1},
            "b": {"x": 1},
            "c": {"x": 1},
            "condition": "a or b and c",
        }
    )
    ev = {"x": 1}
    assert match(r, ev) is True
    r2 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "c": {"x": 1},
            "condition": "a and b or c",
        }
    )
    assert match(r2, ev) is True
    r3 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 1},
            "condition": "not a and b",
        }
    )
    assert match(r3, ev) is False
    r4 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 1},
            "condition": "not (a and b)",
        }
    )
    assert match(r4, ev) is False
    r5 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "condition": "not a or b",
        }
    )
    assert match(r5, ev) is False


def test_condition_case_insensitive_operators():
    r = rule({"sel": {"a": 1}, "condition": "NOT sel OR sel"})
    assert match(r, {"a": 1})
    assert match(r, {"a": 2})


def test_condition_selection_names_case_sensitive():
    r = rule({"Sel": {"a": 1}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)


def test_quantifiers():
    r = rule(
        {
            "sel_a": {"a": 1},
            "sel_b": {"b": 2},
            "sel_c": {"c": 3},
            "condition": "2 of sel_*",
        }
    )
    assert match(r, {"a": 1, "b": 2}) is True
    assert match(r, {"a": 1}) is False

    r_all = rule(
        {
            "sel_a": {"a": 1},
            "sel_b": {"b": 2},
            "condition": "all of sel_*",
        }
    )
    assert match(r_all, {"a": 1, "b": 2}) is True
    assert match(r_all, {"a": 1}) is False

    r_them = rule(
        {
            "sel_a": {"a": 1},
            "sel_b": {"b": 2},
            "condition": "1 of them",
        }
    )
    assert match(r_them, {"a": 1}) is True
    assert match(r_them, {"a": 3}) is False

    r_all_them = rule(
        {
            "sel_a": {"a": 1},
            "sel_b": {"b": 2},
            "condition": "all of them",
        }
    )
    assert match(r_all_them, {"a": 1}) is False
    assert match(r_all_them, {"a": 1, "b": 2}) is True


def test_quantifier_no_match_pattern():
    r = rule({"a": {"x": 1}, "condition": "1 of z_*"})
    with pytest.raises(RuleError):
        validate(r)
    r2 = rule({"a": {"x": 1}, "condition": "1 of them"})
    assert match(r2, {"x": 1})


def test_condition_errors():
    bad = [
        "",
        "a and",
        "and a",
        "(a",
        "a)",
        "a b",
        "1 of",
        "0 of them",
        "foo",
        "a || b",
    ]
    for cond in bad:
        with pytest.raises(RuleError):
            validate(rule({"a": {"x": 1}, "b": {"x": 2}, "condition": cond}))


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": 1}}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"a": {"x": 1}}}, {})
    with pytest.raises(RuleError):
        run({"title": "t", "detection": {"a": {"x": 1}}}, [])


# --- Running ------------------------------------------------------------


def test_run_without_threshold():
    r = rule({"s": {"a": 1}, "condition": "s"})
    events = [{"a": 1, "ts": 1}, {"a": 2, "ts": 2}, {"a": 1, "ts": 3}]
    assert run(r, events) == [
        {"title": "t", "ts": 1},
        {"title": "t", "ts": 3},
    ]


def test_threshold_basic():
    r = rule(
        {"s": {"msg|contains": "fail"}, "condition": "s"},
        threshold={"count": 3, "seconds": 10, "by": "src"},
    )
    events = [
        {"msg": "fail", "src": "1.1.1.1", "ts": 0},
        {"msg": "fail", "src": "2.2.2.2", "ts": 1},
        {"msg": "fail", "src": "1.1.1.1", "ts": 5},
        {"msg": "fail", "src": "1.1.1.1", "ts": 10},  # 10-0 <= 10 -> alert
        {"msg": "fail", "src": "1.1.1.1", "ts": 10},  # window starts over
        {"msg": "fail", "src": "1.1.1.1", "ts": 15},
        {"msg": "fail", "src": "1.1.1.1", "ts": 20},  # alert at 20
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 10, "key": "1.1.1.1"},
        {"title": "t", "ts": 20, "key": "1.1.1.1"},
    ]


def test_threshold_window_expiry():
    r = rule(
        {"s": {"a": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 5, "by": "src"},
    )
    events = [
        {"a": 1, "src": "k", "ts": 0},
        {"a": 1, "src": "k", "ts": 6},  # 6-0 > 5 -> expired
        {"a": 1, "src": "k", "ts": 7},  # 7-6 <= 5 -> alert
    ]
    assert run(r, events) == [{"title": "t", "ts": 7, "key": "k"}]


def test_threshold_ignores_missing_key_and_nonmatching():
    r = rule(
        {"s": {"a": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 100, "by": "src"},
    )
    events = [
        {"a": 1, "ts": 0},
        {"a": 1, "src": "k", "ts": 1},
        {"a": 2, "src": "k", "ts": 2},
        {"a": 1, "src": "k", "ts": 3},
    ]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "k"}]


def test_threshold_key_type_preserved():
    r = rule(
        {"s": {"a": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 100, "by": "src"},
    )
    events = [
        {"a": 1, "src": 42, "ts": 1},
        {"a": 1, "src": 42, "ts": 2},
        {"a": 1, "src": "42", "ts": 3},
        {"a": 1, "src": "42", "ts": 4},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 2, "key": 42},
        {"title": "t", "ts": 4, "key": "42"},
    ]


def test_threshold_count_one():
    r = rule(
        {"s": {"a": 1}, "condition": "s"},
        threshold={"count": 1, "seconds": 100, "by": "src"},
    )
    events = [{"a": 1, "src": "k", "ts": 1}, {"a": 1, "src": "k", "ts": 2}]
    assert run(r, events) == [
        {"title": "t", "ts": 1, "key": "k"},
        {"title": "t", "ts": 2, "key": "k"},
    ]
