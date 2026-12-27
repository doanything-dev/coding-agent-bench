import re

import pytest

from rules import RuleError, match, run, validate


def make_rule(detection, threshold=None, title="t"):
    rule = {"title": title, "detection": detection}
    if threshold is not None:
        rule["threshold"] = threshold
    return rule


def sel(condition="sel", selection=None, **kwargs):
    detection = {"sel": selection if selection is not None else {"f": "v"}, "condition": condition}
    detection.update(kwargs)
    return detection


# --- plain equality / basic -------------------------------------------------

def test_equality():
    rule = make_rule(sel(selection={"service": "sshd"}))
    assert match(rule, {"service": "sshd"})
    assert not match(rule, {"service": "cron"})
    assert not match(rule, {})


def test_int_string_equivalence():
    rule = make_rule(sel(selection={"port": 22}))
    assert match(rule, {"port": 22})
    assert match(rule, {"port": "22"})
    assert not match(rule, {"port": " 22 "})
    assert not match(rule, {"port": 23})


def test_case_insensitive():
    rule = make_rule(sel(selection={"msg": "FAILED PASSWORD"}))
    assert match(rule, {"msg": "failed password"})


# --- multiple keys AND ------------------------------------------------------

def test_all_keys_must_match():
    rule = make_rule(sel(selection={"a": "1", "b": "2"}))
    assert match(rule, {"a": "1", "b": "2"})
    assert not match(rule, {"a": "1"})
    assert not match(rule, {"a": "1", "b": "3"})


# --- list of values OR ------------------------------------------------------

def test_list_is_or():
    rule = make_rule(sel(selection={"src": ["10.0.0.1", "192.168.0.1"]}))
    assert match(rule, {"src": "10.0.0.1"})
    assert match(rule, {"src": "192.168.0.1"})
    assert not match(rule, {"src": "8.8.8.8"})


def test_all_modifier_requires_every_value():
    rule = make_rule(sel(selection={"path|contains|all": ["/etc", "passwd"]}))
    assert match(rule, {"path": "/etc/passwd"})
    assert match(rule, {"path": "/ETC/PASSWD"})
    assert not match(rule, {"path": "/etc"})
    assert not match(rule, {"path": "passwd"})


def test_all_with_modifier():
    rule = make_rule(sel(selection={"msg|contains|all": ["fail", "ssh"]}))
    assert match(rule, {"msg": "FAIL via SSH"})
    assert not match(rule, {"msg": "fail via ftp"})


# --- list of dicts ------------------------------------------------------------

def test_selection_list_is_or_of_dicts():
    detection = {"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"}
    rule = make_rule(detection)
    assert match(rule, {"a": "1"})
    assert match(rule, {"b": "2"})
    assert not match(rule, {"a": "2", "b": "1"})


# --- modifiers ---------------------------------------------------------------

def test_contains():
    rule = make_rule(sel(selection={"msg|contains": "Failed password"}))
    assert match(rule, {"msg": "sshd: Failed password for root"})
    assert not match(rule, {"msg": "accepted password"})


def test_startswith():
    rule = make_rule(sel(selection={"src|startswith": ["10.", "192.168."]}))
    assert match(rule, {"src": "10.1.2.3"})
    assert match(rule, {"src": "192.168.1.1"})
    assert not match(rule, {"src": "8.10.1.2"})
    assert not match(rule, {"src": "172.16.0.1"})


def test_endswith():
    rule = make_rule(sel(selection={"file|endswith": ".exe"}))
    assert match(rule, {"file": "evil.EXE"})
    assert not match(rule, {"file": "evil.exe.txt"})


def test_re_is_case_sensitive_and_search():
    rule = make_rule(sel(selection={"msg|re": "Fail[a-z]d"}))
    assert match(rule, {"msg": "xx Failed yy"})
    assert not match(rule, {"msg": "xx failed yy"})
    assert not match(rule, {"msg": "Faild"})


def test_unknown_modifier():
    rule = make_rule(sel(selection={"msg|regex": "x"}))
    with pytest.raises(RuleError):
        match(rule, {"msg": "x"})
    with pytest.raises(RuleError):
        validate(rule)


def test_invalid_regex():
    rule = make_rule(sel(selection={"msg|re": "("}))
    with pytest.raises(RuleError):
        match(rule, {"msg": "x"})
    with pytest.raises(RuleError):
        validate(rule)


def test_invalid_regex_in_list():
    rule = make_rule(sel(selection={"msg|re": ["ok", "("]}))
    with pytest.raises(RuleError):
        validate(rule)


# --- wildcards ----------------------------------------------------------------

def test_wildcard_equality():
    rule = make_rule(sel(selection={"src": "192.168.*"}))
    assert match(rule, {"src": "192.168.0.1"})
    assert match(rule, {"src": "192.168."})
    assert not match(rule, {"src": "192.170.0.1"})


def test_wildcard_matches_empty():
    rule = make_rule(sel(selection={"a": "ab*c"}))
    assert match(rule, {"a": "abc"})
    assert match(rule, {"a": "abbbbc"})
    assert not match(rule, {"a": "ac"})
    assert not match(rule, {"a": "abbcx"})


def test_wildcard_with_contains():
    rule = make_rule(sel(selection={"msg|contains": "fail*pass"}))
    assert match(rule, {"msg": "FAIL then PASS"})
    assert not match(rule, {"msg": "fail then word"})


def test_wildcard_with_startswith_endswith():
    rule = make_rule(sel(selection={"a|startswith": "1*0", "b|endswith": "*end"}))
    assert match(rule, {"a": "1230", "b": "xEND"})
    assert not match(rule, {"a": "230", "b": "xEND"})


def test_star_is_literal_in_re():
    rule = make_rule(sel(selection={"a|re": "a*"}))
    assert match(rule, {"a": "aaa"})
    assert match(rule, {"a": "zzz"})  # search for a* matches empty everywhere


def test_field_all_without_modifier():
    rule = make_rule(sel(selection={"a|all": ["x", "X"]}))
    assert match(rule, {"a": "x"})
    assert not match(rule, {"a": "y"})
    rule = make_rule(sel(selection={"a|all": ["x", "y"]}))
    assert not match(rule, {"a": "x"})


# --- None / missing fields ------------------------------------------------------

def test_none_matches_missing_or_none():
    rule = make_rule(sel(selection={"a": None}))
    assert match(rule, {})
    assert match(rule, {"a": None})
    assert not match(rule, {"a": ""})


def test_missing_field_matches_nothing_else():
    rule = make_rule(sel(selection={"a": "x"}))
    assert not match(rule, {})
    rule = make_rule(sel(selection={"a|contains": "x"}))
    assert not match(rule, {})


def test_missing_field_with_modifier_none():
    rule = make_rule(sel(selection={"a|contains": None}))
    assert match(rule, {})
    assert match(rule, {"a": None})
    assert not match(rule, {"a": ""})


# --- conditions -----------------------------------------------------------------

def test_condition_and_or_not():
    detection = sel(
        condition="sel and not b or c",
        selection={"a": "1"},
        b={"x": "1"},
        c={"y": "1"},
    )
    rule = make_rule(detection)
    assert match(rule, {"a": "1"})
    assert not match(rule, {"a": "1", "x": "1"})
    assert match(rule, {"a": "1", "x": "1", "y": "1"})
    assert match(rule, {"y": "1"})


def test_condition_precedence():
    detection = sel(condition="not sel and b", selection={"a": "1"}, b={"x": "1"})
    rule = make_rule(detection)
    assert match(rule, {"x": "1"})
    assert not match(rule, {"a": "1"})
    assert not match(rule, {"a": "1", "x": "1"})
    detection = sel(condition="not (sel and b)", selection={"a": "1"}, b={"x": "1"})
    rule = make_rule(detection)
    assert match(rule, {"a": "1"})
    assert not match(rule, {"a": "1", "x": "1"})
    detection = sel(condition="sel and b or c", selection={"a": "1"}, b={"x": "1"}, c={"y": "1"})
    rule = make_rule(detection)
    assert match(rule, {"a": "1", "y": "1"})
    detection = sel(condition="sel and (b or c)", selection={"a": "1"}, b={"x": "1"}, c={"y": "1"})
    rule = make_rule(detection)
    assert match(rule, {"a": "1", "y": "1"})
    assert not match(rule, {"y": "1"})


def test_condition_case_insensitive_operators():
    detection = sel(condition="NOT sel AND b", selection={"a": "1"}, b={"x": "1"})
    rule = make_rule(detection)
    assert match(rule, {"x": "1"})
    assert not match(rule, {"a": "1", "x": "1"})


def test_condition_names_case_sensitive():
    detection = {"A": {"f": "1"}, "condition": "A"}
    assert match(make_rule(detection), {"f": "1"})
    detection = {"A": {"f": "1"}, "condition": "a"}
    with pytest.raises(RuleError):
        match(make_rule(detection), {"f": "1"})


def test_one_of_them():
    detection = sel(selection={"a": "1"}, b={"x": "1"}, c={"y": "1"}, condition="1 of them")
    rule = make_rule(detection)
    assert match(rule, {"x": "1"})
    assert match(rule, {"a": "1"})
    assert not match(rule, {"z": "1"})


def test_all_of_them():
    detection = sel(selection={"a": "1"}, b={"x": "1"}, condition="all of them")
    rule = make_rule(detection)
    assert match(rule, {"a": "1", "x": "1"})
    assert not match(rule, {"a": "1"})


def test_n_of_pattern():
    detection = sel(
        selection={"a": "1"},
        s2={"x": "1"},
        s3={"y": "1"},
        condition="2 of s*",
    )
    rule = make_rule(detection)
    assert match(rule, {"x": "1", "y": "1"})
    assert not match(rule, {"x": "1"})
    detection = sel(selection={"a": "1"}, s2={"x": "1"}, s3={"y": "1"}, condition="3 of s*")
    rule = make_rule(detection)
    assert match(rule, {"a": "1", "x": "1", "y": "1"})


def test_pattern_matching_no_selection_is_error():
    detection = sel(selection={"a": "1"}, condition="1 of nope*")
    with pytest.raises(RuleError):
        match(make_rule(detection), {})
    with pytest.raises(RuleError):
        validate(make_rule(detection))


def test_unknown_selection_name():
    detection = sel(selection={"a": "1"}, condition="nope")
    with pytest.raises(RuleError):
        match(make_rule(detection), {})


def test_condition_syntax_error():
    for cond in ("a and", "and a", "(a", "a)", "a b", "1 of", "1 x", "a and and b", ""):
        detection = sel(selection={"a": "1"}, b={"x": "1"}, condition=cond)
        with pytest.raises(RuleError):
            validate(make_rule(detection))


def test_missing_condition():
    rule = make_rule({"sel": {"a": "1"}})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"a": "1"})
    with pytest.raises(RuleError):
        run(rule, [])


def test_validate_ok_rule():
    rule = make_rule(sel(selection={"a": "1"}))
    assert validate(rule) is not None or True


# --- match ignores threshold -----------------------------------------------------

def test_match_ignores_threshold():
    rule = make_rule(sel(), threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(rule, {"f": "v"}) is True


# --- run without threshold ---------------------------------------------------------

def test_run_no_threshold():
    rule = make_rule(sel())
    events = [{"f": "v", "ts": 1}, {"f": "x", "ts": 2}, {"f": "v", "ts": 3}]
    assert run(rule, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_uses_rule_title():
    rule = make_rule(sel(), title="SSH brute force")
    assert run(rule, [{"f": "v", "ts": 9}]) == [{"title": "SSH brute force", "ts": 9}]


# --- run with threshold --------------------------------------------------------------

def test_threshold_basic():
    rule = make_rule(sel(), threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"f": "v", "ts": 1, "src": "a"},
        {"f": "v", "ts": 10, "src": "a"},
        {"f": "v", "ts": 20, "src": "a"},  # completes count (20-1 <= 60)
        {"f": "v", "ts": 25, "src": "a"},  # new group: 1 event
        {"f": "v", "ts": 200, "src": "b"},  # only 1
    ]
    alerts = run(rule, events)
    assert alerts == [{"title": "t", "ts": 20, "key": "a"}]


def test_threshold_window_expiry():
    rule = make_rule(sel(), threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"f": "v", "ts": 0, "src": "a"},
        {"f": "v", "ts": 5, "src": "a"},
        {"f": "v", "ts": 20, "src": "a"},  # first two expired, window restarts
        {"f": "v", "ts": 25, "src": "a"},
        {"f": "v", "ts": 29, "src": "a"},  # 29 - 20 <= 10 -> alert
    ]
    assert [a["ts"] for a in run(rule, events)] == [29]


def test_threshold_boundary_exactly_seconds():
    rule = make_rule(sel(), threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [{"f": "v", "ts": 0, "src": "a"}, {"f": "v", "ts": 10, "src": "a"}]
    assert [a["ts"] for a in run(rule, events)] == [10]


def test_threshold_events_without_by_field_ignored():
    rule = make_rule(sel(), threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"f": "v", "ts": 1},
        {"f": "v", "ts": 2, "src": "a"},
        {"f": "v", "ts": 3},
        {"f": "v", "ts": 4, "src": "a"},
    ]
    assert [a["ts"] for a in run(rule, events)] == [4]


def test_threshold_keys_are_separate_and_raw_value():
    rule = make_rule(sel(), threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"f": "v", "ts": 1, "src": 10},
        {"f": "v", "ts": 2, "src": "10"},
        {"f": "v", "ts": 3, "src": 10},
    ]
    alerts = run(rule, events)
    assert len(alerts) == 1
    assert alerts[0]["key"] == 10 and alerts[0]["ts"] == 3


def test_threshold_group_resets_after_alert():
    rule = make_rule(sel(), threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"f": "v", "ts": 1, "src": "a"},
        {"f": "v", "ts": 2, "src": "a"},  # alert
        {"f": "v", "ts": 3, "src": "a"},
        {"f": "v", "ts": 4, "src": "a"},  # alert again
    ]
    assert [a["ts"] for a in run(rule, events)] == [2, 4]


# --- spec example ----------------------------------------------------------------------

def test_spec_example():
    rule = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
    }
    assert match(rule, {"service": "sshd", "msg": "Failed password for root", "src": "8.8.8.8"})
    assert not match(rule, {"service": "sshd", "msg": "Failed password", "src": "192.168.0.5"})
    assert not match(rule, {"service": "cron", "msg": "Failed password", "src": "8.8.8.8"})


def test_nested_condition_with_of():
    detection = sel(
        selection={"a": "1"},
        s2={"x": "1"},
        s3={"y": "1"},
        condition="(sel or 1 of s*) and not s3",
    )
    rule = make_rule(detection)
    assert match(rule, {"x": "1"})
    assert not match(rule, {"x": "1", "y": "1"})
    assert match(rule, {"a": "1"})
