import re

import pytest

from rules import RuleError, match, run, validate


def rule(detection, **kw):
    r = {"title": "t", "detection": detection}
    r.update(kw)
    return r


def sel(detection):
    return rule(detection)


# --------------------------------------------------------------- selections

def test_plain_equality():
    d = {"s": {"service": "sshd"}, "condition": "s"}
    assert match(sel(d), {"service": "sshd"})
    assert not match(sel(d), {"service": "cron"})


def test_equality_is_case_insensitive():
    d = {"s": {"service": "SSHD"}, "condition": "s"}
    assert match(sel(d), {"service": "sshd"})
    assert match(sel(d), {"service": "SsHd"})


def test_int_and_str_values_are_equal():
    d = {"s": {"port": 22}, "condition": "s"}
    assert match(sel(d), {"port": "22"})
    assert match(sel(d), {"port": 22})
    assert not match(sel(d), {"port": "23"})


def test_list_is_or():
    d = {"s": {"src|startswith": ["10.", "192.168."]}, "condition": "s"}
    assert match(sel(d), {"src": "10.0.0.1"})
    assert match(sel(d), {"src": "192.168.1.1"})
    assert not match(sel(d), {"src": "8.8.8.8"})


def test_all_modifier_requires_every_value():
    d = {"s": {"msg|contains|all": ["failed", "password"]}, "condition": "s"}
    assert match(sel(d), {"msg": "Failed Password for root"})
    assert not match(sel(d), {"msg": "Failed for root"})


def test_all_with_single_value():
    d = {"s": {"msg|all": "failed"}, "condition": "s"}
    assert match(sel(d), {"msg": "FAILED"})
    assert not match(sel(d), {"msg": "FAILED now"})


def test_bare_all_is_plain_equality_over_list():
    d = {"s": {"service|all": ["sshd", "sshd"]}, "condition": "s"}
    assert match(sel(d), {"service": "SSHD"})
    d2 = {"s": {"service|all": ["sshd", "cron"]}, "condition": "s"}
    assert not match(sel(d2), {"service": "sshd"})


def test_contains():
    d = {"s": {"msg|contains": "Failed password"}, "condition": "s"}
    assert match(sel(d), {"msg": "FAILED PASSWORD for root"})
    assert not match(sel(d), {"msg": "accepted password"})


def test_startswith_endswith():
    d = {"s": {"src|startswith": "10.", "file|endswith": ".log"}, "condition": "s"}
    assert match(sel(d), {"src": "10.1.2.3", "file": "app.LOG"})
    assert not match(sel(d), {"src": "110.1.2.3", "file": "app.log"})
    assert not match(sel(d), {"src": "10.1.2.3", "file": "app.txt"})


def test_re_is_case_sensitive_and_unanchored():
    d = {"s": {"msg|re": "Fail"}, "condition": "s"}
    assert match(sel(d), {"msg": "password Fail"})
    assert not match(sel(d), {"msg": "password fail"})
    assert not match(sel(d), {"msg": "password"})


def test_wildcard():
    d = {"s": {"src": "10.*"}, "condition": "s"}
    assert match(sel(d), {"src": "10.0.0.1"})
    assert match(sel(d), {"src": "10."})
    assert match(sel(d), {"src": "10"}) is False
    assert not match(sel(d), {"src": "110.0.0.1"})
    d = {"s": {"src": "10*"}, "condition": "s"}
    assert match(sel(d), {"src": "10"})


def test_wildcard_with_modifiers():
    d = {"s": {"msg|contains": "fail*now"}, "condition": "s"}
    assert match(sel(d), {"msg": "FAILED and NOW"})
    assert not match(sel(d), {"msg": "failed or never"})


def test_wildcard_matches_everything():
    d = {"s": {"anything": "*"}, "condition": "s"}
    assert match(sel(d), {"anything": ""})
    assert match(sel(d), {"anything": "x"})
    assert not match(sel(d), {})


def test_none_matches_missing_field():
    d = {"s": {"user": None}, "condition": "s"}
    assert match(sel(d), {})
    assert match(sel(d), {"user": None})
    assert not match(sel(d), {"user": ""})
    assert not match(sel(d), {"user": "root"})


def test_none_in_list():
    d = {"s": {"user": [None, "root"]}, "condition": "s"}
    assert match(sel(d), {})
    assert match(sel(d), {"user": "ROOT"})
    assert not match(sel(d), {"user": "cron"})


def test_missing_field_matches_nothing_else():
    d = {"s": {"user": ""}, "condition": "s"}
    assert not match(sel(d), {})


def test_selection_list_is_or_of_dicts():
    d = {
        "s": [
            {"service": "sshd"},
            {"service": "cron", "user": "root"},
        ],
        "condition": "s",
    }
    assert match(sel(d), {"service": "SSHD"})
    assert match(sel(d), {"service": "cron", "user": "root"})
    assert not match(sel(d), {"service": "cron", "user": "bin"})


# ---------------------------------------------------------------- conditions

def test_condition_operators_and_precedence():
    d = {"a": {"v": "x"}, "b": {"w": "y"}, "condition": "a and not b"}
    assert match(rule(d), {"v": "x"})
    assert not match(rule(d), {"v": "x", "w": "y"})
    d = {"a": {"v": "x"}, "b": {"w": "y"}, "condition": "a or b"}
    assert match(rule(d), {"w": "y"})
    assert not match(rule(d), {})
    # not binds tighter than and, and binds tighter than or
    d = {"a": {"v": "x"}, "b": {"w": "y"}, "c": {"z": "z"}, "condition": "not a and b or c"}
    assert match(rule(d), {"w": "y"})
    assert not match(rule(d), {"v": "x", "w": "y"})
    assert match(rule(d), {"z": "z"})
    d = {"a": {"v": "x"}, "b": {"w": "y"}, "condition": "not (a and b)"}
    assert match(rule(d), {"v": "x"})
    assert not match(rule(d), {"v": "x", "w": "y"})


def test_condition_case_insensitive_operators():
    d = {"a": {"v": "x"}, "b": {"w": "y"}, "condition": "NOT a AND b OR (a AND b)"}
    assert match(rule(d), {"w": "y"})
    assert not match(rule(d), {"v": "x"})


def test_of_them():
    d = {
        "a": {"v": "x"},
        "b": {"w": "y"},
        "c": {"z": "z"},
        "condition": "1 of them",
    }
    assert match(rule(d), {"z": "z"})
    assert not match(rule(d), {})
    d["condition"] = "all of them"
    assert match(rule(d), {"v": "X", "w": "Y", "z": "Z"})
    assert not match(rule(d), {"v": "X", "w": "Y"})
    d["condition"] = "2 of them"
    assert match(rule(d), {"v": "X", "w": "Y"})
    assert not match(rule(d), {"v": "X"})


def test_of_pattern():
    d = {
        "sel_a": {"v": "x"},
        "sel_b": {"w": "y"},
        "other": {"z": "z"},
        "condition": "1 of sel_*",
    }
    assert match(rule(d), {"v": "X"})
    assert not match(rule(d), {"z": "Z"})
    d["condition"] = "all of sel_*"
    assert match(rule(d), {"v": "X", "w": "Y"})
    assert not match(rule(d), {"v": "X", "z": "Z"})


def test_of_pattern_matching_nothing_is_error():
    d = {"a": {"v": "x"}, "condition": "1 of nope_*"}
    with pytest.raises(RuleError):
        match(rule(d), {"v": "x"})
    with pytest.raises(RuleError):
        validate(rule(d))


def test_unknown_selection_name_is_error():
    d = {"a": {"v": "x"}, "condition": "a and b"}
    with pytest.raises(RuleError):
        match(rule(d), {"v": "x"})
    with pytest.raises(RuleError):
        run(rule(d), [])


def test_missing_condition_is_error():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"v": "x"}}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"a": {"v": "x"}}}, {})


def test_syntax_error():
    for cond in ("a and", "( a", "a b", "and a", "a of", "1 of", "a )", ""):
        d = {"a": {"v": "x"}, "condition": cond}
        with pytest.raises(RuleError):
            validate(rule(d))


def test_unknown_modifier_is_error():
    d = {"a": {"v|regex": "x"}, "condition": "a"}
    with pytest.raises(RuleError):
        validate(rule(d))


def test_invalid_regex_is_error():
    d = {"a": {"v|re": "x("}, "condition": "a"}
    with pytest.raises(RuleError):
        validate(rule(d))
    d = {"a": {"v|re": ["ok", "x("]}, "condition": "a"}
    with pytest.raises(RuleError):
        validate(rule(d))


def test_validate_accepts_good_rules():
    d = {
        "fail": {"service": "sshd", "msg|contains": "Failed password"},
        "internal": {"src|startswith": ["10.", "192.168."]},
        "condition": "fail and not internal",
    }
    validate({"title": "SSH brute force", "detection": d})


def test_match_and_run_raise_like_validate():
    bad_rules = [
        rule({"a": {"v|bogus": "x"}, "condition": "a"}),
        rule({"a": {"v|re": "("}, "condition": "a"}),
        rule({"a": {"v": "x"}, "condition": "a and"}),
        rule({"a": {"v": "x"}, "condition": "nope"}),
        rule({"a": {"v": "x"}}),
    ]
    for bad in bad_rules:
        with pytest.raises(RuleError):
            validate(bad)
        with pytest.raises(RuleError):
            match(bad, {"v": "x"})
        with pytest.raises(RuleError):
            run(bad, [{"v": "x", "ts": 1}])


# ------------------------------------------------------------------ running

def test_run_without_threshold():
    d = {"a": {"v": "x"}, "condition": "a"}
    events = [{"v": "x", "ts": 1}, {"v": "y", "ts": 2}, {"v": "X", "ts": 3}]
    assert run(rule(d), events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_empty_events():
    d = {"a": {"v": "x"}, "condition": "a"}
    assert run(rule(d), []) == []


def test_threshold_basic():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"v": "x", "ts": 1, "src": "h1"},
        {"v": "x", "ts": 2, "src": "h2"},
        {"v": "x", "ts": 3, "src": "h1"},
        {"v": "x", "ts": 4, "src": "h1"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 4, "key": "h1"}]


def test_threshold_window_expiry():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"v": "x", "ts": 0, "src": "h1"},
        {"v": "x", "ts": 20, "src": "h1"},
        {"v": "x", "ts": 40, "src": "h1"},
        {"v": "x", "ts": 100, "src": "h1"},
        {"v": "x", "ts": 101, "src": "h1"},
        {"v": "x", "ts": 102, "src": "h1"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 102, "key": "h1"}]


def test_threshold_boundary_is_inclusive():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [{"v": "x", "ts": 0, "src": "h"}, {"v": "x", "ts": 60, "src": "h"}]
    assert run(r, events) == [{"title": "t", "ts": 60, "key": "h"}]
    r = rule(d, threshold={"count": 2, "seconds": 59, "by": "src"})
    assert run(r, events) == []


def test_threshold_resets_after_alert():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"v": "x", "ts": 1, "src": "h"},
        {"v": "x", "ts": 2, "src": "h"},
        {"v": "x", "ts": 3, "src": "h"},
        {"v": "x", "ts": 4, "src": "h"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 2, "key": "h"},
        {"title": "t", "ts": 4, "key": "h"},
    ]


def test_threshold_groups_independently():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"v": "x", "ts": 1, "src": "a"},
        {"v": "x", "ts": 2, "src": "b"},
        {"v": "x", "ts": 3, "src": "a"},
        {"v": "x", "ts": 4, "src": "b"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 3, "key": "a"},
        {"title": "t", "ts": 4, "key": "b"},
    ]


def test_threshold_ignores_events_without_by_field():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"v": "x", "ts": 1},
        {"v": "x", "ts": 2, "src": "h"},
        {"v": "x", "ts": 3},
        {"v": "x", "ts": 4, "src": "h"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 4, "key": "h"}]


def test_threshold_key_is_value_as_in_event():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 1, "seconds": 60, "by": "src"})
    events = [{"v": "x", "ts": 1, "src": 22}, {"v": "x", "ts": 2, "src": "22"}]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 1, "key": 22},
        {"title": "t", "ts": 2, "key": "22"},
    ]


def test_threshold_count_one():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 1, "seconds": 60, "by": "src"})
    events = [{"v": "x", "ts": 5, "src": "h"}, {"v": "y", "ts": 6, "src": "h"}]
    assert run(r, events) == [{"title": "t", "ts": 5, "key": "h"}]


def test_threshold_uses_only_matching_events():
    d = {"a": {"v": "x"}, "b": {"v": "y"}, "condition": "a and not b"}
    r = rule(d, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"v": "x", "ts": 1, "src": "h"},
        {"v": "y", "ts": 2, "src": "h"},  # not matching, must not count
        {"v": "x", "ts": 3, "src": "h"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "h"}]


def test_threshold_does_not_affect_match():
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(r, {"v": "x"}) is True


def test_events_order_preserved():
    d = {"a": {"v": "x"}, "condition": "a"}
    events = [{"v": "x", "ts": 9}, {"v": "x", "ts": 1}, {"v": "x", "ts": 5}]
    assert [a["ts"] for a in run(rule(d), events)] == [9, 1, 5]


def test_threshold_sliding_window():
    # 0 and 5 fall out of the 10s window; 20, 25, 30 form a valid window.
    d = {"a": {"v": "x"}, "condition": "a"}
    r = rule(d, threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"v": "x", "ts": 0, "src": "h"},
        {"v": "x", "ts": 5, "src": "h"},
        {"v": "x", "ts": 20, "src": "h"},
        {"v": "x", "ts": 25, "src": "h"},
        {"v": "x", "ts": 30, "src": "h"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 30, "key": "h"}]


def test_all_of_with_list_and_modifier():
    d = {
        "a": {"msg|contains|all": ["foo", "bar"]},
        "condition": "a",
    }
    assert match(rule(d), {"msg": "FOO baz BAR"})
    assert not match(rule(d), {"msg": "foo only"})


def test_n_of_pattern_with_three():
    d = {
        "sel_1": {"v": "1"},
        "sel_2": {"v": "2"},
        "sel_3": {"v": "3"},
        "condition": "3 of sel_*",
    }
    assert not match(rule(d), {"v": "1", "v2": "2"})
    assert match(rule(d), {"v": "1"}) is False  # only sel_1 (v==1)
    # build an event matching all three via lists
    d2 = {
        "sel_1": {"v": "1"},
        "sel_2": {"v": "1"},
        "sel_3": {"v": "1"},
        "condition": "3 of sel_*",
    }
    assert match(rule(d2), {"v": "1"})


# ------------------------------------------------------- spec example rule

def test_spec_example():
    r = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
        "threshold": {"count": 5, "seconds": 60, "by": "src"},
    }
    events = []
    for i, src in enumerate(["1.2.3.4"] * 5 + ["10.0.0.9"] * 5):
        events.append(
            {"service": "sshd", "msg": "Failed password for root", "src": src, "ts": i}
        )
    alerts = run(r, events)
    assert alerts == [{"title": "SSH brute force", "ts": 4, "key": "1.2.3.4"}]
    assert match(r, {"service": "sshd", "msg": "Failed password", "src": "1.2.3.4"})
    assert not match(r, {"service": "sshd", "msg": "Failed password", "src": "10.0.0.1"})
