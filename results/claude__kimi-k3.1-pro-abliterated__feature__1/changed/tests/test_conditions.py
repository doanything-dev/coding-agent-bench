import pytest

from rules import RuleError, match, run, validate


def condition_rule(condition):
    return {
        "title": "conditions",
        "detection": {
            "a": {"kind": "a"},
            "b": {"kind": "b"},
            "sel_one": {"kind": "one"},
            "sel_two": {"kind": "two"},
            "other": {"kind": "other"},
            "condition": condition,
        },
    }


def event(kind=None):
    return {"kind": kind} if kind is not None else {}


def test_and_or_parentheses_and_not():
    rule = {
        "title": "boolean",
        "detection": {
            "a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1},
            "condition": "(a or b) and not c",
        },
    }
    assert match(rule, {"a": 1})
    assert match(rule, {"b": 1})
    assert not match(rule, {"a": 1, "c": 1})
    assert not match(rule, {"c": 1})
    assert not match(rule, {})
    assert not match(condition_rule("a and b and sel_one"), event("a"))


def test_operator_precedence():
    rule = condition_rule("a or b and sel_one")
    assert match(rule, event("a"))
    assert not match(rule, event("b"))
    assert not match(rule, event("one"))
    assert match(condition_rule("sel_one or a and b"), event("one"))
    assert not match(condition_rule("not a and b"), event("a"))
    assert match(condition_rule("not a and b"), event("b"))
    assert match(condition_rule("not not a"), event("a"))

    # Both operands can match even though each needs the same event fields.
    overlapping = {
        "title": "overlap",
        "detection": {
            "x": {"msg|contains": "failed"},
            "y": {"msg|contains": "password"},
            "condition": "x and y",
        },
    }
    assert match(overlapping, {"msg": "Failed password"})
    assert not match(overlapping, {"msg": "Failed login"})


def test_parentheses_override_precedence():
    assert not match(condition_rule("(a or b) and sel_one"), event("a"))
    assert not match(condition_rule("(a or b) and sel_one"), event("b"))
    assert not match(condition_rule("not (a or b)"), event("a"))
    assert not match(condition_rule("not (a or b)"), event("b"))


def test_operators_and_of_are_case_insensitive():
    with pytest.raises(RuleError):
        validate(condition_rule("A OR B"))  # names stay case-sensitive
    assert match(condition_rule("a AnD NoT b"), event("a"))
    assert match(condition_rule("1 Of sel_*"), event("one"))
    assert not match(condition_rule("ALL OF sel_*"), event("one"))
    assert match(condition_rule("1 oF ThEm"), event("other"))


def test_numeric_quantifiers():
    rule = condition_rule("2 of sel_*")
    assert not match(rule, event("one"))
    assert not match(rule, event("two"))
    assert not match(rule, event("other"))
    assert match(condition_rule("1 of sel_*"), event("one"))
    assert match(condition_rule("1 of sel_*"), event("two"))
    assert not match(condition_rule("1 of sel_*"), event("other"))
    assert not match(condition_rule("3 of sel_*"), event("one"))

    two = condition_rule("2 of sel_*")
    two["detection"]["sel_one"] = {"msg|contains": "failed"}
    two["detection"]["sel_two"] = {"msg|contains": "password"}
    assert match(two, {"msg": "Failed password"})
    assert not match(two, {"msg": "Failed login"})
    assert not match(two, {"msg": "Password accepted"})


def test_all_and_them():
    assert not match(condition_rule("all of sel_*"), event("one"))
    assert not match(condition_rule("all of sel_*"), event("other"))
    assert not match(condition_rule("all of them"), event("other"))
    both_rule = condition_rule("all of sel_*")
    both_rule["detection"]["sel_one"] = {"kind|contains": "o"}
    both_rule["detection"]["sel_two"] = {"kind|contains": "tw"}
    assert match(both_rule, event("two"))
    assert not match(both_rule, event("one"))
    both_rule["detection"]["condition"] = "all of them"
    for name in ("a", "b", "other"):
        both_rule["detection"][name] = {"kind|contains": "tw"}
    assert match(both_rule, event("two"))
    assert not match(condition_rule("1 of them"), {})
    assert match(condition_rule("1 of them"), event("one"))
    assert match(condition_rule("1 of them"), event("other"))


def test_selection_names_are_case_sensitive():
    with pytest.raises(RuleError):
        validate(condition_rule("A"))
    with pytest.raises(RuleError):
        validate(condition_rule("1 of SEL_*"))
    assert not match(condition_rule("1 of them and not other"), event("other"))


@pytest.mark.parametrize(
    "condition",
    [
        "", " ", "a b", "a and", "and a", "a or or b", "a + b",
        "(a", "a)", "()", "(a or b", "not", "not and a", "a NOT b",
        "1 of", "1 of missing_*", "all of missing_*", "0 of sel_*",
        "-1 of sel_*", "1.0 of sel_*", "one of sel_*", "1 sel_*",
        "1 of them extra", "1 of a", "1 of *", "1 of sel_",
        "missing", "THEM", "all", "¹ of sel_*", ("9" * 5000) + " of sel_*",
    ],
)
def test_invalid_conditions(condition):
    rule = condition_rule(condition)
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, event("a"))
    with pytest.raises(RuleError):
        run(rule, [])


def test_missing_condition():
    rule = {"title": "missing", "detection": {"a": {"kind": "a"}}}
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, event("a"))
    with pytest.raises(RuleError):
        run(rule, [])


def test_all_can_satisfy_each_selection_in_a_quantified_group():
    rule = {
        "title": "all quantifier",
        "detection": {
            "words": {"msg|contains|all": ["failed", "password"]},
            "source": {"src|all": ["10.*", "192.168.*"]},
            "condition": "1 of them",
        },
    }
    assert match(rule, {"msg": "Failed password for user"})
    assert not match(rule, {"msg": "Failed login"})
