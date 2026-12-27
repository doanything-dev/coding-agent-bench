import pytest

from rules import RuleError, match


def rule(detection, condition):
    return {"title": "t", "detection": dict(detection, condition=condition)}


def test_condition_names_are_case_sensitive():
    r = rule({"sel": {"a": 1}}, "sel")
    assert match(r, {"a": 1})
    with pytest.raises(RuleError):
        match(rule({"sel": {"a": 1}}, "SEL"), {"a": 1})


def test_operators_case_insensitive():
    r = rule({"a": {"x": 1}, "b": {"y": 2}}, "a AND b")
    assert not match(r, {"x": 1})
    assert match(r, {"x": 1, "y": 2})
    r2 = rule({"a": {"x": 1}, "b": {"y": 2}}, "NOT a")
    assert not match(r2, {"x": 1})
    assert match(r2, {"x": 2})


def test_precedence_and_over_or():
    r = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}}, "a or b and c")
    # parsed as a or (b and c)
    assert match(r, {"x": 1})
    assert not match(r, {"y": 1})
    assert match(r, {"y": 1, "z": 1})


def test_parentheses():
    r = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}}, "(a or b) and not c")
    assert match(r, {"x": 1})
    assert match(r, {"y": 1})
    assert not match(r, {"x": 1, "z": 1})


def test_one_of_them():
    r = rule({"a": {"x": 1}, "b": {"y": 1}}, "1 of them")
    assert match(r, {"x": 1})
    assert match(r, {"y": 1})
    assert not match(r, {"x": 2})


def test_one_of_pattern():
    r = rule({"sel_a": {"x": 1}, "sel_b": {"y": 1}, "other": {"z": 1}},
             "1 of sel_*")
    assert match(r, {"x": 1})
    assert not match(r, {"z": 1})


def test_all_of():
    r = rule({"a": {"x": 1}, "b": {"y": 1}}, "all of them")
    assert not match(r, {"x": 1})
    assert match(r, {"x": 1, "y": 1})


def test_all_of_pattern_case_insensitive_keyword():
    r = rule({"sel_a": {"x": 1}, "sel_b": {"y": 1}}, "ALL of sel_*")
    assert match(r, {"x": 1, "y": 1})


def test_n_of_is_at_least_n():
    r = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}}, "2 of them")
    assert not match(r, {"x": 1})
    assert match(r, {"x": 1, "y": 1})
    assert match(r, {"x": 1, "y": 1, "z": 1})


def test_pattern_matching_no_selection_is_error():
    r = rule({"a": {"x": 1}}, "1 of nosel_*")
    with pytest.raises(RuleError):
        match(r, {})


def test_unknown_selection_is_error():
    r = rule({"a": {"x": 1}}, "nope")
    with pytest.raises(RuleError):
        match(r, {})


def test_syntax_error():
    for condition in ("a and", "(a", "a b", "and a", "1 of", "a or or b", ""):
        with pytest.raises(RuleError):
            match(rule({"a": {"x": 1}}, condition), {})


def test_missing_condition():
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"a": {"x": 1}}}, {})


def test_validate_accepts_valid_rule():
    from rules import validate

    validate(rule({"a": {"x|re": "ok"}}, "a"))
