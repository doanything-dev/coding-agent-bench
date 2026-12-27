"""Tests for the full behaviour described in SPEC.md."""

import pytest

from rules import RuleError, match, run, validate


def rule(selections, condition):
    detection = dict(selections)
    detection["condition"] = condition
    return {"title": "t", "detection": detection}


# --- Selections: modifiers -------------------------------------------------


def test_equality_is_case_insensitive():
    r = rule({"sel": {"service": "SSHD"}}, "sel")
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "cron"})


def test_values_compared_as_strings():
    r = rule({"sel": {"port": "22"}}, "sel")
    assert match(r, {"port": 22})
    r2 = rule({"sel": {"port": 22}}, "sel")
    assert match(r2, {"port": "22"})


def test_contains():
    r = rule({"sel": {"msg|contains": "failed password"}}, "sel")
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "Accepted password"})


def test_startswith():
    r = rule({"sel": {"src|startswith": ["10.", "192.168."]}}, "sel")
    assert match(r, {"src": "10.0.0.5"})
    assert match(r, {"src": "192.168.1.1"})
    assert not match(r, {"src": "172.16.0.1"})


def test_endswith():
    r = rule({"sel": {"path|endswith": ".log"}}, "sel")
    assert match(r, {"path": "/var/log/app.log"})
    assert not match(r, {"path": "/var/log/app.txt"})


def test_re_is_case_sensitive_and_unanchored():
    r = rule({"sel": {"msg|re": "assword"}}, "sel")
    assert match(r, {"msg": "Failed password"})
    assert not match(r, {"msg": "Failed PASSWORD"})  # case-sensitive
    r2 = rule({"sel": {"msg|re": "^Failed"}}, "sel")
    assert match(r2, {"msg": "Failed password"})  # anchored explicitly
    assert not match(r2, {"msg": "not Failed"})


def test_equality_is_exact_not_regex():
    r = rule({"sel": {"msg": "a.c"}}, "sel")
    assert match(r, {"msg": "a.c"})
    assert not match(r, {"msg": "abc"})  # '.' is literal without |re


def test_unknown_modifier():
    r = rule({"sel": {"msg|bogus": "x"}}, "sel")
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"msg": "x"})


def test_invalid_regex():
    r = rule({"sel": {"msg|re": "["}}, "sel")
    with pytest.raises(RuleError):
        validate(r)


# --- Selections: lists, all, None ------------------------------------------


def test_list_value_is_or():
    r = rule({"sel": {"service": ["sshd", "cron"]}}, "sel")
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "nginx"})


def test_all_modifier_requires_every_value():
    r = rule({"sel": {"msg|contains|all": ["failed", "password"]}}, "sel")
    assert match(r, {"msg": "failed password attempt"})
    assert not match(r, {"msg": "failed login"})


def test_all_without_modifier_is_equality_and():
    r = rule({"sel": {"service|all": ["sshd", "sshd"]}}, "sel")
    assert match(r, {"service": "sshd"})
    r2 = rule({"sel": {"msg|contains|all": ["a", "b"]}}, "sel")
    assert not match(r2, {"msg": "a"})


def test_selection_as_list_of_dicts_is_or():
    r = rule({"sel": [{"service": "sshd"}, {"service": "cron"}]}, "sel")
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "nginx"})


def test_none_matches_missing_or_none_field():
    r = rule({"sel": {"user": None}}, "sel")
    assert match(r, {})  # missing field
    assert match(r, {"user": None})  # explicitly None
    assert not match(r, {"user": ""})  # empty string is not None
    assert not match(r, {"user": "root"})


def test_missing_field_matches_nothing_else():
    r = rule({"sel": {"service": "sshd"}}, "sel")
    assert not match(r, {})
    r2 = rule({"sel": {"msg|contains": "x"}}, "sel")
    assert not match(r2, {})
    r3 = rule({"sel": {"msg|re": "x"}}, "sel")
    assert not match(r3, {})


def test_empty_string_is_a_real_value():
    r = rule({"sel": {"msg": ""}}, "sel")
    assert match(r, {"msg": ""})
    assert not match(r, {})


# --- Wildcards --------------------------------------------------------------


def test_wildcard_in_equality():
    r = rule({"sel": {"src": "10.*"}}, "sel")
    assert match(r, {"src": "10.0.0.1"})
    assert match(r, {"src": "10."})  # '*' matches none too
    assert not match(r, {"src": "192.168.0.1"})


def test_wildcard_alone_matches_any_present_value():
    r = rule({"sel": {"msg": "*"}}, "sel")
    assert match(r, {"msg": "anything"})
    assert match(r, {"msg": ""})
    assert not match(r, {})  # missing field matches nothing


def test_wildcard_with_modifiers():
    r = rule({"sel": {"msg|contains": "ass*word"}}, "sel")
    assert match(r, {"msg": "class password"})
    assert match(r, {"msg": "class word"})  # '*' matches the space
    assert not match(r, {"msg": "cl word"})  # no 'ass'
    r2 = rule({"sel": {"msg|endswith": "*word"}}, "sel")
    assert match(r2, {"msg": "password"})
    assert not match(r2, {"msg": "power"})


# --- Conditions --------------------------------------------------------------


def test_condition_operators_and_precedence():
    # "and" binds tighter than "or": a or (b and c)
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "c": {"z": "1"}}, "a or b and c")
    # a True, b False, c False -> True. With the wrong precedence
    # ((a or b) and c) this would be False.
    assert match(r, {"x": "1", "y": "0", "z": "0"})
    assert match(r, {"x": "0", "y": "1", "z": "1"})  # b and c
    assert not match(r, {"x": "0", "y": "1", "z": "0"})  # b alone


def test_not_binds_tighter_than_and():
    # "not a and b" == "(not a) and b"
    r = rule({"a": {"x": "0"}, "b": {"y": "0"}}, "not a and b")
    # a False, b False -> (not a) and b == False; not(a and b) would be True
    assert not match(r, {"x": "1", "y": "1"})
    assert match(r, {"x": "1", "y": "0"})  # not a True, b True


def test_parentheses():
    r = rule({"a": {"x": "1"}, "b": {"x": "2"}, "c": {"y": "1"}}, "(a or b) and c")
    assert match(r, {"x": "1", "y": "1"})
    assert match(r, {"x": "2", "y": "1"})
    assert not match(r, {"x": "1", "y": "0"})


def test_operators_are_case_insensitive():
    r = rule({"a": {"x": "1"}, "b": {"x": "2"}}, "a OR b")
    assert match(r, {"x": "1"})
    r2 = rule({"a": {"x": "1"}, "b": {"x": "2"}}, "a AND b")
    assert not match(r2, {"x": "1"})
    r3 = rule({"a": {"x": "1"}}, "NOT a")
    assert not match(r3, {"x": "1"})


def test_selection_names_are_case_sensitive():
    r = rule({"A": {"x": "1"}, "a": {"x": "2"}}, "A")
    assert match(r, {"x": "1"})
    assert not match(r, {"x": "2"})


def test_one_of_them():
    r = rule({"a": {"x": "1"}, "b": {"x": "2"}}, "1 of them")
    assert match(r, {"x": "1"})
    assert match(r, {"x": "2"})
    assert not match(r, {"x": "3"})


def test_all_of_them():
    r = rule({"a": {"x": "1"}, "b": {"x": "1"}}, "all of them")
    assert match(r, {"x": "1"})
    r2 = rule({"a": {"x": "1"}, "b": {"x": "2"}}, "all of them")
    assert not match(r2, {"x": "1"})


def test_n_of_glob_pattern():
    r = rule({"sel_1": {"x": "1"}, "sel_2": {"x": "1"}, "other": {"x": "9"}}, "2 of sel_*")
    assert match(r, {"x": "1"})
    r2 = rule({"sel_1": {"x": "1"}, "sel_2": {"x": "0"}, "other": {"x": "9"}}, "2 of sel_*")
    assert not match(r2, {"x": "1"})  # only one sel_* matches, need 2
    r3 = rule({"sel_1": {"x": "1"}, "sel_2": {"x": "0"}, "other": {"x": "9"}}, "1 of sel_*")
    assert match(r3, {"x": "1"})


def test_pattern_matching_no_selection_is_error():
    r = rule({"a": {"x": "1"}}, "1 of b_*")
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"x": "1"})


def test_of_pattern_must_be_them_or_trailing_star():
    r = rule({"a": {"x": "1"}}, "1 of a")
    with pytest.raises(RuleError):
        validate(r)


# --- Validation errors -------------------------------------------------------


def test_unknown_selection_name():
    r = rule({"a": {"x": "1"}}, "b")
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"x": "1"})
    with pytest.raises(RuleError):
        run(r, [{"x": "1", "ts": 0}])


def test_condition_syntax_errors():
    for cond in ["", "sel and", "(sel", "sel)", "sel )", "1 of", "all of", "and sel"]:
        r = rule({"sel": {"x": "1"}}, cond)
        with pytest.raises(RuleError):
            validate(r)


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"x": "1"}}})
    with pytest.raises(RuleError):
        validate({"title": "t"})


def test_valid_rule_passes_validate():
    r = rule({"sel": {"x": "1"}}, "sel")
    validate(r)  # must not raise


# --- match ignores threshold --------------------------------------------------


def test_match_ignores_threshold():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 5, "seconds": 60, "by": "src"}
    assert match(r, {"x": "1"})


# --- run without threshold -----------------------------------------------------


def test_run_without_threshold():
    r = rule({"sel": {"x": "1"}}, "sel")
    events = [{"x": "1", "ts": 1}, {"x": "0", "ts": 2}, {"x": "1", "ts": 3}]
    assert run(r, events) == [
        {"title": "t", "ts": 1},
        {"title": "t", "ts": 3},
    ]


def test_run_validates_even_with_no_events():
    r = rule({"sel": {"x": "1"}}, "missing")
    with pytest.raises(RuleError):
        run(r, [])


# --- run with threshold ---------------------------------------------------------


def test_threshold_basic():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"x": "1", "src": "a", "ts": 0},
        {"x": "1", "src": "a", "ts": 30},
        {"x": "1", "src": "a", "ts": 31},
    ]
    alerts = run(r, events)
    assert alerts == [{"title": "t", "ts": 30, "key": "a"}]


def test_threshold_window_boundary_is_inclusive():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [{"x": "1", "src": "a", "ts": 0}, {"x": "1", "src": "a", "ts": 60}]
    assert run(r, events) == [{"title": "t", "ts": 60, "key": "a"}]


def test_threshold_window_excludes_beyond_seconds():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [{"x": "1", "src": "a", "ts": 0}, {"x": "1", "src": "a", "ts": 61}]
    assert run(r, events) == []


def test_threshold_resets_group_after_alert():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    # alert at ts 10 (events 0 and 10); then 20 and 30 form a new pair
    events = [
        {"x": "1", "src": "a", "ts": 0},
        {"x": "1", "src": "a", "ts": 10},
        {"x": "1", "src": "a", "ts": 20},
        {"x": "1", "src": "a", "ts": 30},
    ]
    alerts = run(r, events)
    assert [a["ts"] for a in alerts] == [10, 30]


def test_threshold_ignores_events_without_by_field():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [{"x": "1", "ts": 0}, {"x": "1", "src": "a", "ts": 1}]
    assert run(r, events) == []


def test_threshold_groups_are_independent():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"x": "1", "src": "a", "ts": 0},
        {"x": "1", "src": "b", "ts": 1},
        {"x": "1", "src": "a", "ts": 2},
        {"x": "1", "src": "b", "ts": 3},
    ]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 2, "key": "a"},
        {"title": "t", "ts": 3, "key": "b"},
    ]


def test_threshold_key_keeps_original_value():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 1, "seconds": 60, "by": "src"}
    events = [{"x": "1", "src": 7, "ts": 0}]
    assert run(r, events) == [{"title": "t", "ts": 0, "key": 7}]


def test_threshold_count_one_alerts_every_matching_event():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 1, "seconds": 60, "by": "src"}
    events = [{"x": "1", "src": "a", "ts": 0}, {"x": "0", "ts": 1}, {"x": "1", "src": "a", "ts": 5}]
    assert run(r, events) == [
        {"title": "t", "ts": 0, "key": "a"},
        {"title": "t", "ts": 5, "key": "a"},
    ]


def test_threshold_only_counts_matching_events():
    r = rule({"sel": {"x": "1"}}, "sel")
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"x": "1", "src": "a", "ts": 0},
        {"x": "0", "src": "a", "ts": 1},  # not matching
        {"x": "1", "src": "a", "ts": 2},
    ]
    assert run(r, events) == [{"title": "t", "ts": 2, "key": "a"}]


# --- spec example ---------------------------------------------------------------


def test_spec_example():
    r = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
    }
    validate(r)
    assert match(r, {"service": "sshd", "msg": "Failed password for root", "src": "8.8.8.8"})
    assert not match(r, {"service": "sshd", "msg": "Failed password", "src": "10.0.0.1"})
    assert not match(r, {"service": "cron", "msg": "Failed password", "src": "8.8.8.8"})
    assert not match(r, {"service": "sshd", "msg": "Accepted password", "src": "8.8.8.8"})