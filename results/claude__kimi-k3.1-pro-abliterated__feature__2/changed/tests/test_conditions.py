import pytest

from rules import RuleError, match, run, validate


def rule(condition):
    return {
        "title": "test",
        "detection": {
            "a": {"a": "yes"},
            "b": {"b": "yes"},
            "c": {"c": "yes"},
            "sel_one": {"one": "yes"},
            "sel_two": {"two": "yes"},
            "condition": condition,
        },
    }


@pytest.mark.parametrize(
    ("condition", "event", "expected"),
    [
        ("a or b and c", {"a": "yes"}, True),
        ("a or b and c", {"b": "yes"}, False),
        ("(a or b) and c", {"a": "yes"}, False),
        ("not a and b", {"b": "yes"}, True),
        ("not (a or b)", {"a": "yes"}, False),
        ("NOT a AND b", {"b": "yes"}, True),
        ("a AnD NOT b", {"a": "yes"}, True),
        ("a or b or sel_one", {"one": "yes"}, True),
    ],
)
def test_boolean_conditions(condition, event, expected):
    assert match(rule(condition), event) is expected


def test_quantifiers():
    both = {"one": "yes", "two": "yes"}
    one = {"one": "yes"}
    none = {}
    assert match(rule("1 of sel_*"), one)
    assert not match(rule("1 of sel_*"), none)
    assert match(rule("2 of sel_*"), both)
    assert not match(rule("2 of sel_*"), one)
    assert match(rule("all of sel_*"), both)
    assert not match(rule("all of sel_*"), one)
    assert match(rule("ALL OF sel_*"), both)
    assert match(rule("all of them"), {"a": "yes", "b": "yes", "c": "yes", "one": "yes", "two": "yes"})
    assert not match(rule("all of them"), one)
    assert match(rule("not 1 of sel_*"), none)


def test_quantifiers_compose_with_boolean_operators():
    assert match(rule("a and 2 of sel_*"), {"a": "yes", "one": "yes", "two": "yes"})
    assert not match(rule("a and 2 of sel_*"), {"a": "yes", "one": "yes"})
    assert match(rule("a or all of sel_*"), {"one": "yes", "two": "yes"})


@pytest.mark.parametrize(
    "condition",
    [
        "",
        "a and",
        "and a",
        "a b",
        "(a",
        "a)",
        "()",
        "1 sel_*",
        "1 of",
        "0 of sel_*",
        "1 of exact_name",
        "1 of sel_* trailing",
        "not",
    ],
)
def test_condition_syntax_errors(condition):
    with pytest.raises(RuleError):
        validate(rule(condition))


def test_condition_semantic_errors():
    for condition in ["missing", "A", "1 of no_match_*", "3 of sel_*"]:
        with pytest.raises(RuleError):
            validate(rule(condition))
        with pytest.raises(RuleError):
            match(rule(condition), {})
        with pytest.raises(RuleError):
            run(rule(condition), [])


def test_missing_condition_is_an_error():
    with pytest.raises(RuleError):
        validate({"detection": {"a": {"a": "yes"}}})
