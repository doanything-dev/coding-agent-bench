"""Conditions and validation (SPEC.md rules 7-9)."""

import pytest

from rules import RuleError, match, run, validate


def make(condition, **selections):
    return {"title": "t", "detection": dict(selections, condition=condition)}


def test_and_or_not_and_precedence():
    rule = make(
        "not a and b or c",
        a={"x": "1"},
        b={"x": "2"},
        c={"x": "3"},
    )
    # (not a and b) or c
    assert match(rule, {"x": "1"}) is False
    assert match(rule, {"x": "2"}) is True
    assert match(rule, {"x": "3"}) is True


def test_and_binds_tighter_than_or():
    rule = make("a or b and c", a={"x": "1"}, b={"x": "2"}, c={"x": "3"})
    assert match(rule, {"x": "1"}) is True   # a
    assert match(rule, {"x": "3"}) is False  # a false, b false -> false
    rule2 = make("a and b or c", a={"x": "1"}, b={"x": "2"}, c={"x": "3"})
    assert match(rule2, {"x": "3"}) is True


def test_parentheses():
    rule = make("(a or b) and not c", a={"x": "1"}, b={"x": "2"}, c={"x": "3"})
    # x=1: a true -> (a or b) true; c false -> not c true -> match
    assert match(rule, {"x": "1"}) is True
    # x=2: a false, b true -> (a or b) true; c false -> match
    assert match(rule, {"x": "2"}) is True
    # x=3: (a or b) false -> no match
    assert match(rule, {"x": "3"}) is False
    # c true blocks the whole expression
    rule2 = make("(a or b) and not c", a={"x": "1"}, b={"x": "5"}, c={"x": "3"})
    assert match(rule2, {"x": "3"}) is False
    assert match(rule2, {"x": "1"}) is True


def test_operators_case_insensitive_names_case_sensitive():
    # operators are case-insensitive
    rule = make("a AND a", a={"x": "1"})
    assert match(rule, {"x": "1"})
    rule2 = make("sel OR sel", sel={"x": "1"})
    assert match(rule2, {"x": "1"})
    # but selection names are case-sensitive
    with pytest.raises(RuleError):
        match(make("SEL", sel={"x": "1"}), {"x": "1"})
    with pytest.raises(RuleError):
        match(make("A", a={"x": "1"}), {"x": "1"})


def test_one_of_pattern():
    rule = make("1 of sel_*", sel_a={"x": "1"}, sel_b={"x": "2"})
    assert match(rule, {"x": "1"}) is True
    assert match(rule, {"x": "2"}) is True
    assert match(make("1 of them", a={"x": "1"}, b={"x": "2"}), {"x": "1"})
    assert match(make("1 of them", a={"x": "1"}, b={"x": "2"}), {"x": "2"})


def test_n_of_pattern():
    # "N of PATTERN" means at least N selections match
    rule = make("2 of sel_*", sel_a={"x": "1"}, sel_b={"x": "1"}, other={"x": "5"})
    assert match(rule, {"x": "1"}) is True
    rule2 = make("2 of sel_*", sel_a={"x": "1"}, sel_b={"x": "5"})
    assert match(rule2, {"x": "1"}) is False
    # 3 of them requires all three selections to match
    rule3 = make("3 of them", a={"x": "1"}, b={"x": "1"}, c={"x": "1"})
    assert match(rule3, {"x": "1"}) is True
    rule4 = make("3 of them", a={"x": "1"}, b={"x": "2"}, c={"x": "3"})
    assert match(rule4, {"x": "1"}) is False
    # N larger than the number of selections can never be satisfied
    rule5 = make("4 of them", a={"x": "1"}, b={"x": "1"})
    assert match(rule5, {"x": "1"}) is False


def test_all_of_pattern():
    rule = make("all of them", a={"x": "1"}, b={"x": "1"})
    assert match(rule, {"x": "1"}) is True
    rule2 = make("all of them", a={"x": "1"}, b={"x": "2"})
    assert match(rule2, {"x": "1"}) is False
    rule3 = make("all of sel_*", sel_a={"x": "1"}, sel_b={"x": "1"})
    assert match(rule3, {"x": "1"}) is True


def test_pattern_matching_nothing_is_error():
    rule = make("1 of nope_*", a={"x": "1"})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"x": "1"})
    with pytest.raises(RuleError):
        run(rule, [{"x": "1", "ts": 0}])


def test_syntax_errors():
    for condition in ("", "a and", "a or", "(a", "a)", "not", "()", "and",
                      "1 of", "all of", "0 of a", "of a", "a b"):
        rule = make(condition, a={"x": "1"})
        with pytest.raises(RuleError):
            validate(rule)


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": "1"}}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"a": {"x": "1"}}}, {"x": "1"})
    with pytest.raises(RuleError):
        run({"title": "t", "detection": {"a": {"x": "1"}}}, [{"x": "1", "ts": 0}])


def test_unknown_modifier():
    for modifier in ("glob", "regex", "match"):
        rule = {"title": "t", "detection": {"a": {"x|" + modifier: "1"},
                                            "condition": "a"}}
        with pytest.raises(RuleError):
            validate(rule)


def test_invalid_regex():
    rule = {"title": "t", "detection": {"a": {"x|re": "["}, "condition": "a"}}
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"x": "["})
    with pytest.raises(RuleError):
        run(rule, [{"x": "x", "ts": 0}])


def test_unknown_selection_name():
    rule = make("missing", a={"x": "1"})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"x": "1"})
    with pytest.raises(RuleError):
        run(rule, [{"x": "1", "ts": 0}])


def test_validate_returns_none_for_valid_rule():
    assert validate(make("a", a={"x": "1"})) is None