import pytest

from rules import RuleError, match, validate


def rule(detection):
    return {"title": "t", "detection": detection}


def test_precedence_not_and_or():
    # a or b and c  ==  a or (b and c)
    r = rule({
        "a": {"x": "1"},
        "b": {"y": "1"},
        "c": {"z": "1"},
        "condition": "a or b and c",
    })
    assert match(r, {"x": "1"})                      # a true
    assert not match(r, {"y": "1"})                  # b and c false
    assert match(r, {"y": "1", "z": "1"})            # b and c true
    # (a or b) and c  ==  (a or b) and c, different grouping
    r2 = rule({
        "a": {"x": "1"},
        "b": {"y": "1"},
        "c": {"z": "1"},
        "condition": "(a or b) and c",
    })
    assert not match(r2, {"x": "1"})                 # a or b true, c false
    assert match(r2, {"y": "1", "z": "1"})


def test_not_binds_tighter_than_and():
    r = rule({
        "a": {"x": "1"},
        "b": {"y": "1"},
        "condition": "not a and b",
    })
    assert not match(r, {"x": "1", "y": "1"})
    assert match(r, {"y": "1"})


def test_operators_case_insensitive_names_case_sensitive():
    r = rule({
        "A": {"x": "1"},
        "b": {"y": "1"},
        "condition": "A AND b Or A",
    })
    assert match(r, {"x": "1"})
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"y": "1"})          # b alone: A AND b is false
    # selection names are case-sensitive: "a" is not "A"
    with pytest.raises(RuleError):
        match(rule({"A": {"x": "1"}, "condition": "a"}), {"x": "1"})


def test_of_them():
    r = rule({
        "a": {"x": "1"},
        "b": {"y": "1"},
        "condition": "all of them",
    })
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})


def test_of_pattern():
    r = rule({
        "sel_a": {"x": "1"},
        "sel_b": {"y": "1"},
        "other": {"z": "1"},
        "condition": "1 of sel_*",
    })
    assert match(r, {"x": "1"})
    assert match(r, {"y": "1", "z": "9"})
    assert not match(r, {"z": "1"})
    assert not match(r, {})


def test_n_of_pattern():
    r = rule({
        "sel_a": {"x": "1"},
        "sel_b": {"y": "1"},
        "sel_c": {"z": "1"},
        "condition": "2 of sel_*",
    })
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})
    assert match(r, {"x": "1", "y": "1", "z": "1"})


def test_all_of_pattern():
    r = rule({
        "sel_a": {"x": "1"},
        "sel_b": {"y": "1"},
        "other": {"z": "1"},
        "condition": "all of sel_*",
    })
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1", "z": "1"})


def test_errors():
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "missing_sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "sel and"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": ""}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "(sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x": "1"}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"x": "1"}}})
    with pytest.raises(RuleError):
        validate({"title": "t"})
    # match and run raise the same errors
    with pytest.raises(RuleError):
        match(rule({"sel": {"x": "1"}, "condition": "nope"}), {"x": "1"})
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x|bogus": "1"}, "condition": "sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"x|re": "["}, "condition": "sel"}))