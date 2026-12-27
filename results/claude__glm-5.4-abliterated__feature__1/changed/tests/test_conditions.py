import pytest

from rules import RuleError, match, run, validate


def rule(condition, **selections):
    return {"title": "t", "detection": {"condition": condition, **selections}}


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"sel": {"a": "1"}}}, {"a": "1"})


@pytest.mark.parametrize(
    "condition, event, expected",
    [
        ("a and b", {"a": 1, "b": 1}, True),
        ("a and b", {"a": 1}, False),
        ("a or b", {"b": 1}, True),
        ("a or b", {}, False),
        ("not a", {"a": 1}, False),
        ("not a or b", {"a": 1, "b": 1}, True),
        ("a AND NOT b", {"a": 1}, True),
        ("not b and a", {"b": 1, "a": 1}, False),
        # precedence: or lowest, not highest
        ("a or b and c", {"a": 1, "b": 1}, True),
        ("a or b and c", {"b": 1}, False),
        ("(a or b) and c", {"b": 1, "c": 1}, True),
        ("not (a or b)", {}, True),
        ("not (a or b)", {"b": 1}, False),
        ("( a )", {"a": 1}, True),
        ("a  and ( b or c )", {"a": 1, "c": 1}, True),
        # 1 of / all of
        ("1 of them", {"b": 1}, True),
        ("1 of them", {}, False),
        ("2 of them", {"a": 1, "b": 1}, True),
        ("2 of them", {"a": 1}, False),
        ("2 of them", {"sel_x": 1, "sel_y": 1}, True),
        ("3 OF THEM", {"a": 1, "b": 1, "c": 1}, True),
        ("1 of sel_*", {"sel_x": 1}, True),
        ("1 of sel_*", {"other": 1}, False),
        ("all of sel_*", {"sel_x": 1}, False),
        ("all of sel_*", {"sel_x": 1, "sel_y": 1}, True),
        ("not 1 of sel_* and other", {"other": 1}, True),
        # case-insensitive operators, case-sensitive names
        ("1 OF them", {"A": 1}, True),
        ("a", {"A": 1}, False),
    ],
)
def test_conditions(condition, event, expected):
    r = rule(condition, a={"a": 1}, b={"b": 1}, c={"c": 1}, A={"A": 1},
             other={"other": 1}, sel_x={"sel_x": 1}, sel_y={"sel_y": 1})
    validate(r)
    assert match(r, event) is expected


def test_all_of_them():
    r = rule("all of them", a={"a": 1}, b={"b": 1})
    assert match(r, {"a": 1, "b": 1}) is True
    assert match(r, {"a": 1}) is False
    r = rule("ALL OF them", a={"a": 1}, b={"b": 1})
    assert match(r, {"b": 1}) is False


@pytest.mark.parametrize(
    "condition",
    [
        "", "a and", "and a", "(a", "a)", "a b", "1 of", "1 them", "0 of them",
        "missing", "1 of missing_*", "all of nothing_*", "of a", "not", "()",
        "c of a", "1 of a", "1 of (a)",
    ],
)
def test_bad_conditions(condition):
    r = rule(condition, a={"a": 1}, b={"b": 1})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"a": 1, "b": 1})
