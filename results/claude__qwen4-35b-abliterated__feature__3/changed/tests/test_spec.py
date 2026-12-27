import pytest

from rules import RuleError, match, run, validate


def rule(sel=None, condition="sel", detection=None):
    if detection is None:
        detection = {"sel": sel if sel is not None else {}, "condition": condition}
    return {"title": "t", "detection": detection}


# --- Selections ---

def test_equality():
    r = rule({"service": "sshd"})
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "cron"})


def test_integer_field_and_value():
    r = rule({"port": 22})
    assert match(r, {"port": "22"})
    assert match(r, {"port": 22})
    assert not match(r, {"port": 23})


def test_and_within_selection():
    r = rule({"a": "1", "b": "2"})
    assert match(r, {"a": "1", "b": "2"})
    assert not match(r, {"a": "1", "b": "3"})


def test_list_is_or():
    r = rule({"service": ["sshd", "cron"]})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "nginx"})


def test_list_of_selections_is_or():
    r = rule(detection={"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"c": "3"})


def test_contains_modifier():
    r = rule({"msg|contains": "Failed password"})
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "Accepted password"})


def test_startswith_endswith():
    r = rule({"ip|startswith": "10."})
    assert match(r, {"ip": "10.0.0.1"})
    assert not match(r, {"ip": "192.168.0.1"})
    r = rule({"path|endswith": ".exe"})
    assert match(r, {"path": "C:\\evil.exe"})
    assert not match(r, {"path": "evil.dll"})


def test_re_modifier():
    r = rule({"msg|re": r"\d+ failed"})
    assert match(r, {"msg": "3 failed attempts"})
    assert not match(r, {"msg": "failed 3 attempts"})  # search, not anchored
    assert match(r, {"msg": "xx3 failed yy"})  # search semantics


def test_case_insensitivity_except_re():
    r = rule({"msg|contains": "FAILED"})
    assert match(r, {"msg": "failed password"})
    r2 = rule({"msg": "SSHd"})
    assert match(r2, {"msg": "sshd"})
    r3 = rule({"msg|re": "SSH"})
    assert match(r3, {"msg": "SSHD"})
    assert not match(r3, {"msg": "sshd"})


def test_wildcard():
    r = rule({"msg|contains": "fail*word"})
    assert match(r, {"msg": "failXword"})
    assert match(r, {"msg": "failword"})
    assert match(r, {"msg": "a failXYword b"})
    assert match(r, {"msg": "failwordy"})  # '*' may match zero chars
    assert not match(r, {"msg": "failxyz"})
    r2 = rule({"ip|startswith": "10.*"})
    assert match(r2, {"ip": "10.0.0.1"})
    r3 = rule({"name": "*evil*"})
    assert match(r3, {"name": "xxevilxx"})
    assert match(r3, {"name": "evil"})


def test_wildcard_with_modifier_all():
    r = rule({"msg|contains|all": ["fail*word", "*password*"]})
    assert match(r, {"msg": "failXword password"})
    assert not match(r, {"msg": "failXword only"})


def test_all_flag_requires_every_value():
    r = rule({"msg|contains|all": ["a", "b"]})
    assert match(r, {"msg": "xaybz"})
    assert not match(r, {"msg": "onlya"})


def test_none_matches_missing_or_none():
    r = rule({"field": None})
    assert match(r, {})
    assert match(r, {"field": None})
    assert not match(r, {"field": ""})
    assert not match(r, {"field": "x"})


def test_missing_field_matches_nothing_else():
    r = rule({"field": "x"})
    assert not match(r, {})


def test_empty_string_is_not_none():
    r = rule({"field": ""})
    assert match(r, {"field": ""})
    assert not match(r, {})


def test_case_insensitive_modifiers_and_all():
    r = rule({"msg|contains|all": ["FAILED", "password"]})
    assert match(r, {"msg": "Failed password for root"})


# --- Conditions ---

def test_not_and_or_precedence():
    det = {
        "a": {"x": "1"},
        "b": {"y": "2"},
        "c": {"z": "3"},
        "condition": "a or b and c",
    }
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1"})
    assert not match(r, {"y": "2"})
    assert match(r, {"y": "2", "z": "3"})
    det["condition"] = "not a"
    r = {"title": "t", "detection": det}
    assert match(r, {"y": "1"})
    assert not match(r, {"x": "1"})


def test_parentheses():
    det = {
        "a": {"x": "1"},
        "b": {"y": "2"},
        "c": {"z": "3"},
        "condition": "(a or b) and c",
    }
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1", "z": "3"})
    assert match(r, {"y": "2", "z": "3"})
    assert not match(r, {"x": "1"})


def test_operator_case_insensitive():
    det = {"a": {"x": "1"}, "b": {"y": "2"}, "condition": "a OR b"}
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1"})
    assert match(r, {"y": "2"})
    det["condition"] = "NOT a"
    r = {"title": "t", "detection": det}
    assert match(r, {"y": "1"})


def test_selection_names_case_sensitive():
    det = {"A": {"x": "1"}, "condition": "a"}
    with pytest.raises(RuleError):
        match({"title": "t", "detection": det}, {"x": "1"})


def test_of_them():
    det = {"a": {"x": "1"}, "b": {"y": "2"}, "c": {"z": "3"}, "condition": "1 of them"}
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1"})
    assert not match(r, {"w": "1"})


def test_all_of_them():
    det = {"a": {"x": "1"}, "b": {"y": "2"}, "condition": "all of them"}
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1", "y": "2"})
    assert not match(r, {"x": "1"})


def test_n_of_pattern():
    det = {
        "sel_a": {"x": "1"},
        "sel_b": {"y": "2"},
        "sel_c": {"z": "3"},
        "condition": "2 of sel_*",
    }
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1", "y": "2"})
    assert match(r, {"z": "3", "x": "1"})
    assert not match(r, {"x": "1"})


def test_all_of_glob():
    det = {"sel_a": {"x": "1"}, "sel_b": {"y": "2"}, "sel_c": {"z": "3"},
           "condition": "all of sel_*"}
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1", "y": "2", "z": "3"})
    assert not match(r, {"x": "1", "y": "2"})


def test_of_plain_name():
    det = {"a": {"x": "1"}, "b": {"y": "2"}, "condition": "1 of a"}
    r = {"title": "t", "detection": det}
    assert match(r, {"x": "1"})
    assert not match(r, {"y": "1"})


def test_glob_pattern_matching_is_case_sensitive():
    det = {"Sel_a": {"x": "1"}, "condition": "1 of sel_*"}
    with pytest.raises(RuleError):
        match({"title": "t", "detection": det}, {"x": "1"})


# --- Validation errors ---

def test_unknown_modifier():
    with pytest.raises(RuleError):
        match(rule({"msg|glob": "x"}), {"msg": "x"})


def test_invalid_regex():
    with pytest.raises(RuleError):
        match(rule({"msg|re": "("}), {"msg": "x"})


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}}})


def test_unknown_selection_name():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": "other"}})


def test_condition_syntax_error():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": "sel and"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": "(sel"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": ""}})


def test_pattern_matches_no_selection():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": "1 of nosel"}})


def test_zero_of():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {}, "condition": "0 of them"}})


def test_validate_raises_for_match_and_run():
    r = {"title": "t", "detection": {"sel": {"m|bogus": "x"}, "condition": "sel"}}
    for fn in (match, run):
        with pytest.raises(RuleError):
            fn(r, {"m": "x"}) if fn is match else fn(r, [])


# --- match ignores threshold ---

def test_match_ignores_threshold():
    r = rule({"service": "sshd"}, condition="sel")
    r["threshold"] = {"count": 5, "seconds": 60, "by": "src"}
    assert match(r, {"service": "sshd"})


# --- run without threshold ---

def test_run_no_threshold():
    r = rule({"service": "sshd"})
    events = [
        {"ts": 0, "service": "sshd"},
        {"ts": 1, "service": "cron"},
        {"ts": 2, "service": "sshd"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 0},
        {"title": "t", "ts": 2},
    ]


# --- run with threshold ---

def test_run_threshold_basic():
    r = rule({"service": "sshd"})
    r["threshold"] = {"count": 3, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 10, "service": "sshd", "src": "b"},
        {"ts": 20, "service": "sshd", "src": "a"},
        {"ts": 30, "service": "sshd", "src": "a"},  # alert: a reaches 3
        {"ts": 100, "service": "sshd", "src": "b"},
        {"ts": 110, "service": "sshd", "src": "b"},
        {"ts": 120, "service": "sshd", "src": "b"},  # alert: b restarts, hits 3
    ]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 30, "key": "a"},
        {"title": "t", "ts": 120, "key": "b"},
    ]


def test_run_threshold_window_boundary():
    r = rule({"service": "sshd"})
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 60, "service": "sshd", "src": "a"},  # last - first == seconds: alert
    ]
    assert run(r, events) == [{"title": "t", "ts": 60, "key": "a"}]


def test_run_threshold_window_reset():
    r = rule({"service": "sshd"})
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 100, "service": "sshd", "src": "a"},  # > 60s: restart count
        {"ts": 150, "service": "sshd", "src": "a"},  # second event in new window
    ]
    assert run(r, events) == [{"title": "t", "ts": 150, "key": "a"}]


def test_run_threshold_missing_by_field_ignored():
    r = rule({"service": "sshd"})
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "service": "sshd"},
        {"ts": 1, "service": "sshd"},
    ]
    assert run(r, events) == []


def test_run_threshold_group_restarts_after_alert():
    r = rule({"service": "sshd"})
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 1, "service": "sshd", "src": "a"},  # alert
        {"ts": 2, "service": "sshd", "src": "a"},  # group restarts
        {"ts": 3, "service": "sshd", "src": "a"},  # alert again
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 1, "key": "a"},
        {"title": "t", "ts": 3, "key": "a"},
    ]


def test_run_threshold_with_condition():
    det = {
        "fail": {"msg|contains": "Failed password"},
        "internal": {"src|startswith": "10."},
        "condition": "fail and not internal",
    }
    r = {"title": "SSH brute force", "detection": det}
    r["threshold"] = {"count": 2, "seconds": 60, "by": "src"}
    events = [
        {"ts": 0, "msg": "Failed password", "src": "203.0.113.5"},
        {"ts": 1, "msg": "Accepted", "src": "203.0.113.5"},  # not a fail
        {"ts": 2, "msg": "Failed password", "src": "203.0.113.5"},
        {"ts": 3, "msg": "Failed password", "src": "10.0.0.1"},  # internal
        {"ts": 4, "msg": "Failed password", "src": "10.0.0.2"},  # internal
    ]
    assert run(r, events) == [{"title": "SSH brute force", "ts": 2, "key": "203.0.113.5"}]