import pytest

from rules import RuleError, match, run, validate


def rule(selection, condition="sel", **extra):
    result = {"title": "alert", "detection": {"sel": selection, "condition": condition}}
    result.update(extra)
    return result


@pytest.mark.parametrize("modifier,value,event_value,expected", [
    (None, "SSHD", "sshd", True),
    ("contains", "Password", "Failed password for root", True),
    ("startswith", "10.", "10.2.3.4", True),
    ("endswith", ".COM", "example.com", True),
    ("re", "Failed.*password", "xxFailed password", True),
    ("re", "failed", "Failed", False),
    (None, 22, "22", True),
    (None, "sshd", "cron", False),
])
def test_modifiers(modifier, value, event_value, expected):
    key = "field" + ("|" + modifier if modifier else "")
    assert match(rule({key: value}), {"field": event_value}) is expected


def test_lists_or_and_all_and_selection_lists():
    assert match(rule({"a|contains": ["one", "two"]}), {"a": "TWO"})
    assert not match(rule({"a|contains|all": ["one", "two"]}), {"a": "one"})
    assert match(rule({"a|contains|all": ["one", "two"]}), {"a": "ONE then two"})
    assert match(rule({"a|all": ["one", "two"]}), {"a": "two"}) is False
    alternatives = [{"a": 1}, {"b": 2}]
    assert match(rule(alternatives), {"b": 2})
    assert not match(rule(alternatives), {"a": 2})


def test_wildcards_work_with_every_non_regex_modifier():
    assert match(rule({"a": "f*o"}), {"a": "foo"})
    assert match(rule({"a": "f*o"}), {"a": "fo"})
    assert not match(rule({"a": "f*o"}), {"a": "food"})
    assert match(rule({"a|contains": "a*c"}), {"a": "xxA-anything-Cxx"})
    assert match(rule({"a|startswith": "a*c"}), {"a": "a-c-more"})
    assert match(rule({"a|endswith": "a*c"}), {"a": "more-a-c"})
    assert not match(rule({"a": "a.c"}), {"a": "abc"})


def test_none_and_missing_fields():
    assert match(rule({"a": None}), {})
    assert match(rule({"a": None}), {"a": None})
    assert not match(rule({"a": None}), {"a": ""})
    assert not match(rule({"a": "x"}), {})
    assert not match(rule({"a": "x"}), {"a": None})


def test_condition_precedence_parentheses_and_case():
    detection = {"a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1},
                 "condition": "a OR b AND NOT c"}
    r = {"title": "x", "detection": detection}
    assert match(r, {"a": 1, "c": 1})
    assert not match(r, {"b": 1, "c": 1})
    assert match(r, {"b": 1})
    detection["condition"] = "(a or b) and not c"
    assert not match(r, {"a": 1, "c": 1})
    assert match(r, {"b": 1})


def test_quantifiers_and_wildcard_patterns():
    detection = {
        "sel_a": {"a": 1}, "sel_b": {"b": 1}, "other": {"c": 1},
        "condition": "2 of sel_*",
    }
    r = {"title": "x", "detection": detection}
    assert not match(r, {"a": 1})
    assert match(r, {"a": 1, "b": 1})
    detection["condition"] = "all of sel_*"
    assert not match(r, {"a": 1})
    assert match(r, {"a": 1, "b": 1})
    detection["condition"] = "1 of them"
    assert match(r, {"c": 1})


@pytest.mark.parametrize("condition", [
    "", "(", "a and", "or a", "a b", "unknown", "0 of sel_*",
    "2 of missing_*", "1 of sel_a", "all of", "not", "a)",
])
def test_invalid_conditions(condition):
    detection = {"sel_a": {"a": 1}, "condition": condition}
    with pytest.raises(RuleError):
        validate({"title": "x", "detection": detection})


def test_validation_errors_are_shared_by_all_entry_points():
    bad_regex = rule({"a|re": "["})
    bad_modifier = rule({"a|upper": "x"})
    for bad in (bad_regex, bad_modifier):
        with pytest.raises(RuleError):
            validate(bad)
        with pytest.raises(RuleError):
            match(bad, {})
        with pytest.raises(RuleError):
            run(bad, [])
    with pytest.raises(RuleError):
        validate({"detection": {"sel": {"a": 1}}})


def test_run_without_threshold_preserves_input_order_and_ignores_threshold_in_match():
    r = rule({"a": 1}, threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [{"a": 1, "src": "x", "ts": 1}, {"a": 0, "ts": 2}, {"a": 1, "src": "x", "ts": 3}]
    assert match(r, {"a": 1})
    assert run(rule({"a": 1}), events) == [{"title": "alert", "ts": 1}, {"title": "alert", "ts": 3}]


def test_threshold_groups_windows_and_resets_after_alert():
    r = rule({"a": 1}, threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"a": 1, "src": "x", "ts": 1},
        {"a": 1, "src": "y", "ts": 2},
        {"a": 1, "ts": 3},
        {"a": 0, "src": "x", "ts": 4},
        {"a": 1, "src": "x", "ts": 10},
        {"a": 1, "src": "x", "ts": 25},
        {"a": 1, "src": "x", "ts": 30},
    ]
    assert run(r, events) == [
        {"title": "alert", "ts": 10, "key": "x"},
        {"title": "alert", "ts": 30, "key": "x"},
    ]


def test_threshold_slides_past_events_outside_the_window():
    r = rule({"a": 1}, threshold={"count": 2, "seconds": 5, "by": "src"})
    events = [
        {"a": 1, "src": "x", "ts": 1},
        {"a": 1, "src": "x", "ts": 10},
        {"a": 1, "src": "x", "ts": 15},
    ]
    assert run(r, events) == [{"title": "alert", "ts": 15, "key": "x"}]
