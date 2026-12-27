import pytest

from rules import RuleError, match, run, validate


def rule_for(selection, condition="sel"):
    return {"title": "test", "detection": {"sel": selection, "condition": condition}}


def test_case_insensitive_equality_and_integer_strings():
    assert match(rule_for({"port": 22}), {"port": "22"})
    assert match(rule_for({"service": "SSHD"}), {"service": "sshd"})


def test_list_alternatives_and_selection_alternatives():
    assert match(rule_for({"service": ["sshd", "cron"]}), {"service": "CRON"})
    selection = [{"service": "sshd"}, {"service": "cron"}]
    assert match(rule_for(selection), {"service": "cron"})
    assert not match(rule_for(selection), {"service": "mail"})


def test_and_within_selection_and_all_values():
    rule = rule_for({"service": "sshd", "msg|contains|all": ["failed", "password"]})
    assert match(rule, {"service": "sshd", "msg": "Failed password for root"})
    assert not match(rule, {"service": "sshd", "msg": "failed login"})


def test_plain_all_requires_every_value():
    rule = rule_for({"msg|all": ["failed", "FAILED"]})
    assert match(rule, {"msg": "failed"})
    assert not match(rule, {"msg": "other"})


def test_modifiers_and_case_sensitivity():
    assert match(rule_for({"msg|contains": "PASSWORD"}), {"msg": "bad password"})
    assert match(rule_for({"msg|startswith": "FAILED"}), {"msg": "failed password"})
    assert match(rule_for({"msg|endswith": "PASSWORD"}), {"msg": "failed password"})
    assert match(rule_for({"msg|re": r"Failed\s+password"}), {"msg": "x Failed  password y"})
    assert not match(rule_for({"msg|re": "failed"}), {"msg": "FAILED"})


def test_wildcards_with_every_modifier():
    assert match(rule_for({"service": "s*d"}), {"service": "sshd"})
    assert match(rule_for({"service": "s*d"}), {"service": "sd"})
    assert match(rule_for({"msg|contains": "fail*word"}), {"msg": "a failed password b"})
    assert match(rule_for({"msg|startswith": "fail*"}), {"msg": "failed password"})
    assert match(rule_for({"msg|endswith": "*word"}), {"msg": "failed password"})
    assert not match(rule_for({"msg": "fail*word"}), {"msg": "a failed password"})
    assert not match(rule_for({"msg": "fail*word"}), {"msg": "failed pass"})


def test_none_missing_and_empty_string():
    assert match(rule_for({"optional": None}), {})
    assert match(rule_for({"optional": None}), {"optional": None})
    assert not match(rule_for({"optional": ""}), {})
    assert not match(rule_for({"optional": None}), {"optional": ""})
    assert not match(rule_for({"optional": "x"}), {})


def test_condition_precedence_parentheses_and_case():
    detection = {
        "a": {"v": "a"},
        "b": {"v": "b"},
        "c": {"v": "c"},
        "condition": "a OR b AND NOT c",
    }
    rule = {"title": "test", "detection": detection}
    assert match(rule, {"v": "a", "c": "not c"})
    assert not match(rule, {"v": "c"})
    detection["condition"] = "(a or b) and not c"
    assert match(rule, {"v": "a", "c": "not c"})
    assert not match(rule, {"v": "c"})


def test_quantifiers_and_patterns():
    detection = {
        "sel_a": {"a": 1},
        "sel_b": {"b": 1},
        "other": {"c": 1},
        "condition": "2 of sel_*",
    }
    rule = {"title": "test", "detection": detection}
    assert match(rule, {"a": 1, "b": 1})
    assert not match(rule, {"a": 1})
    detection["condition"] = "all of sel_*"
    assert not match(rule, {"a": 1})
    detection["condition"] = "1 of them"
    assert match(rule, {"c": 1})
    detection["condition"] = "1 of sel_a"
    with pytest.raises(RuleError):
        match(rule, {})


@pytest.mark.parametrize(
    "condition",
    ["", "a and", "(a", "a b", "unknown", "0 of sel_*", "2 of missing_*"],
)
def test_invalid_conditions(condition):
    detection = {"a": {"v": "a"}, "sel_a": {"v": "a"}, "condition": condition}
    with pytest.raises(RuleError):
        match({"title": "test", "detection": detection}, {})


def test_validation_catches_bad_modifiers_and_regex_even_if_unreachable():
    bad_modifier = rule_for({"msg|upper": "x"})
    with pytest.raises(RuleError):
        validate(bad_modifier)
    bad_regex = {
        "title": "test",
        "detection": {
            "used": {"v": "a"},
            "unused": {"msg|re": "["},
            "condition": "used",
        },
    }
    with pytest.raises(RuleError):
        validate(bad_regex)


def test_missing_condition():
    with pytest.raises(RuleError):
        run({"title": "test", "detection": {"sel": {"v": "a"}}}, [])


def test_run_without_threshold_preserves_order_and_match_ignores_it():
    rule = rule_for({"kind": "a"})
    rule["threshold"] = {"count": 2, "seconds": 10, "by": "src"}
    assert match(rule, {"kind": "a"})
    del rule["threshold"]
    events = [
        {"ts": 1, "kind": "b"},
        {"ts": 2, "kind": "a"},
        {"ts": 3, "kind": "a"},
    ]
    assert run(rule, events) == [{"title": "test", "ts": 2}, {"title": "test", "ts": 3}]


def test_threshold_window_groups_and_resets_after_alert():
    rule = rule_for({"kind": "a"})
    rule["threshold"] = {"count": 3, "seconds": 5, "by": "src"}
    events = [
        {"ts": 1, "kind": "a", "src": "one"},
        {"ts": 2, "kind": "a", "src": "two"},
        {"ts": 3, "kind": "a", "src": "one"},
        {"ts": 6, "kind": "a", "src": "one"},
        {"ts": 7, "kind": "a", "src": "one"},
        {"ts": 8, "kind": "a", "src": "one"},
        {"ts": 9, "kind": "a", "src": "one"},
    ]
    assert run(rule, events) == [
        {"title": "test", "ts": 6, "key": "one"},
        {"title": "test", "ts": 9, "key": "one"},
    ]


def test_threshold_slides_window_and_ignores_missing_group_field():
    rule = rule_for({"kind": "a"})
    rule["threshold"] = {"count": 2, "seconds": 5, "by": "src"}
    events = [
        {"ts": 1, "kind": "a"},
        {"ts": 1, "kind": "a", "src": 10},
        {"ts": 7, "kind": "a", "src": 10},
        {"ts": 12, "kind": "a", "src": 10},
    ]
    assert run(rule, events) == [{"title": "test", "ts": 12, "key": 10}]
