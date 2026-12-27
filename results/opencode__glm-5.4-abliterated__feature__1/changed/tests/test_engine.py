import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


# --- 1. equality, lists, AND of keys ---------------------------------------


def test_all_keys_must_match():
    r = rule({"sel": {"service": "sshd", "msg|contains": "Failed"}, "condition": "sel"})
    assert match(r, {"service": "sshd", "msg": "Failed password"})
    assert not match(r, {"service": "cron", "msg": "Failed password"})
    assert not match(r, {"service": "sshd", "msg": "Accepted"})


def test_list_matches_any():
    r = rule({"sel": {"service": ["sshd", "sudo"]}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "sudo"})
    assert not match(r, {"service": "cron"})


def test_all_modifier_requires_every_value():
    r = rule({"sel": {"msg|contains|all": ["Failed", "password"]}, "condition": "sel"})
    assert match(r, {"msg": "Failed password for root"})
    assert match(r, {"msg": "Failed password"})
    assert not match(r, {"msg": "Failed login"})
    assert not match(r, {"msg": "password accepted"})


def test_all_without_modifier_is_valid():
    r = rule({"sel": {"user|all": ["a", "b"]}, "condition": "sel"})
    assert not match(r, {"user": "a"})
    # A single value with |all is just that value.
    r = rule({"sel": {"user|all": "a"}, "condition": "sel"})
    assert match(r, {"user": "a"})


# --- 2. list of selections ---------------------------------------------------


def test_selection_list_matches_any_dict():
    r = rule({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1", "b": "x"})
    assert match(r, {"a": "x", "b": "2"})
    assert not match(r, {"a": "x", "b": "y"})


# --- 3/4. modifiers ---------------------------------------------------------


def test_contains_startswith_endswith_case_insensitive():
    r = rule(
        {"sel": {"msg|contains": "failed password", "src|startswith": "10.", "user|endswith": "MIN"}, "condition": "sel"}
    )
    assert match(r, {"msg": "Failed Password for", "src": "10.0.0.1", "user": "admin"})
    assert not match(r, {"msg": "Failed Password", "src": "192.168.1.1", "user": "admin"})
    assert not match(r, {"msg": "Failed Password", "src": "10.0.0.1", "user": "root"})


def test_re_is_case_sensitive_and_searches():
    r = rule({"sel": {"msg|re": "Failed [a-z]+"}, "condition": "sel"})
    assert match(r, {"msg": "x Failed password y"})
    assert not match(r, {"msg": "failed password"})


def test_integers_compare_as_strings():
    r = rule({"sel": {"port": "22", "uid": 0}, "condition": "sel"})
    assert match(r, {"port": 22, "uid": "0"})
    assert not match(r, {"port": 23, "uid": "0"})


def test_unknown_modifier_is_error():
    r = rule({"sel": {"msg|regex": "x"}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"msg": "x"})


def test_invalid_regex_is_error():
    r = rule({"sel": {"msg|re": "a("}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        run(r, [])


# --- 5. wildcards -----------------------------------------------------------


def test_wildcard_matches_any_characters_including_none():
    r = rule({"sel": {"msg": "Failed*password"}, "condition": "sel"})
    assert match(r, {"msg": "Failedpassword"})
    assert match(r, {"msg": "Failed secret password"})
    assert match(r, {"msg": "Failed Password"})  # case-insensitive
    assert not match(r, {"msg": "Failed pass word"})
    assert not match(r, {"msg": "password Failed"})


def test_wildcard_is_case_insensitive():
    r = rule({"sel": {"msg": "failed*"}, "condition": "sel"})
    assert match(r, {"msg": "Failed password"})
    assert match(r, {"msg": "failed"})
    assert not match(r, {"msg": "password failed x"})


def test_wildcard_with_modifiers():
    r = rule({"sel": {"msg|contains": "fail*ed", "user|startswith": "ad*in"}, "condition": "sel"})
    assert match(r, {"msg": "xxFAILEDxx", "user": "admin"})
    assert not match(r, {"msg": "fail", "user": "admin"})


def test_wildcard_no_escape_and_other_chars_literal():
    r = rule({"sel": {"msg": "a.b(c)?"}, "condition": "sel"})
    assert match(r, {"msg": "a.b(c)?"})
    assert not match(r, {"msg": "aXbYcZ"})
    # No escape for '*': '\*' is a literal backslash followed by a wildcard.
    r = rule({"sel": {"msg": "a\\*"}, "condition": "sel"})
    assert match(r, {"msg": "a\\"})
    assert match(r, {"msg": "a\\xyz"})
    assert not match(r, {"msg": "a*"})


# --- 6. None ----------------------------------------------------------------


def test_none_matches_missing_or_none():
    r = rule({"sel": {"user": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": "none"})
    assert not match(r, {"user": ""})


def test_missing_field_matches_nothing_else():
    r = rule({"sel": {"user": "*"}, "condition": "sel"})
    assert not match(r, {})
    assert match(r, {"user": ""})
    assert match(r, {"user": "x"})
    r = rule({"sel": {"user|contains": ""}, "condition": "sel"})
    assert not match(r, {})


# --- 7. boolean conditions --------------------------------------------------


def test_condition_operators_and_precedence():
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "c": {"z": "1"},
              "condition": "a or b and c"})
    assert match(r, {"x": "1"})
    assert not match(r, {"y": "1"})
    assert match(r, {"y": "1", "z": "1"})
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "condition": "not a and b"})
    assert match(r, {"y": "1"})
    assert not match(r, {"x": "1", "y": "1"})


def test_condition_parentheses_and_case_insensitive_operators():
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "c": {"z": "1"},
              "condition": "( a OR b ) AND NOT c"})
    assert match(r, {"x": "1"})
    assert not match(r, {"x": "1", "z": "1"})
    assert not match(r, {"z": "1"})


def test_selection_names_are_case_sensitive():
    r = rule({"fail": {"x": "1"}, "condition": "FAIL"})
    with pytest.raises(RuleError):
        validate(r)


# --- 8. N of PATTERN --------------------------------------------------------


def test_one_of_and_all_of_them():
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "condition": "1 of them"})
    assert match(r, {"x": "1"})
    assert match(r, {"y": "1"})
    assert not match(r, {})
    r = rule({"a": {"x": "1"}, "b": {"y": "1"}, "condition": "all of them"})
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})


def test_n_of_wildcard_pattern():
    r = rule({"sel_a": {"x": "1"}, "sel_b": {"y": "1"}, "other": {"z": "1"},
              "condition": "2 of sel_*"})
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1", "z": "1"})
    assert match(r, {"x": "1", "y": "1", "z": "1"})


def test_pattern_matching_nothing_is_error():
    r = rule({"sel": {"x": "1"}, "condition": "1 of missing_*"})
    with pytest.raises(RuleError):
        validate(r)
    r = rule({"condition": "1 of them"})
    with pytest.raises(RuleError):
        validate(r)


def test_condition_errors():
    for condition in ["", "and sel", "sel and", "sel or", "not", "( sel", "sel )",
                      "1 of", "1 sel", "0 of sel_*", "sel sel", "unknown", "1 of sel_"]:
        r = rule({"sel": {"x": "1"}, "condition": condition})
        with pytest.raises(RuleError):
            validate(r)
        with pytest.raises(RuleError):
            match(r, {"x": "1"})


def test_missing_condition_is_error():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"x": "1"}}})
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {}}, {"x": "1"})


# --- 10/11. running ---------------------------------------------------------


def test_run_without_threshold():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"})
    events = [{"ts": 1, "service": "sshd"}, {"ts": 2, "service": "cron"},
              {"ts": 3, "service": "sshd"}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_threshold_groups_and_resets():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"},
              threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "src": "a"},
        {"ts": 2, "service": "sshd", "src": "b"},
        {"ts": 30, "service": "sshd", "src": "a"},   # alert a @30
        {"ts": 40, "service": "sshd", "src": "a"},  # group a restarted here
        {"ts": 100, "service": "sshd", "src": "a"},  # 100 - 40 = 60 -> alert a @100
        {"ts": 130, "service": "sshd", "src": "b"},  # b: 2..130 = 128 > 60 -> evict
        {"ts": 140, "service": "sshd", "src": "b"},  # alert b @140
        {"ts": 141, "service": "sshd", "src": "a"},  # a restarted at 100 -> 1 event only
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 30, "key": "a"},
        {"title": "t", "ts": 100, "key": "a"},
        {"title": "t", "ts": 140, "key": "b"},
    ]


def test_threshold_window_is_last_minus_first():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
              threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"ts": 0, "x": "1", "src": "a"},
        {"ts": 30, "x": "1", "src": "a"},
        {"ts": 100, "x": "1", "src": "a"},  # 0,30,100: 100 > 60 -> evict 0,30
        {"ts": 101, "x": "1", "src": "a"},
        {"ts": 102, "x": "1", "src": "a"},  # 100,101,102 within 60 -> alert
    ]
    assert run(r, events) == [{"title": "t", "ts": 102, "key": "a"}]


def test_threshold_ignores_events_without_by_field_and_keeps_key_type():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
              threshold={"count": 2, "seconds": 60, "by": "uid"})
    events = [
        {"ts": 1, "x": "1"},
        {"ts": 2, "x": "1", "uid": 1000},
        {"ts": 3, "x": "1"},
        {"ts": 4, "x": "1", "uid": 1000},
    ]
    alerts = run(r, events)
    assert alerts == [{"title": "t", "ts": 4, "key": 1000}]
    assert isinstance(alerts[0]["key"], int)


def test_match_ignores_threshold():
    r = rule({"sel": {"x": "1"}, "condition": "sel"},
              threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(r, {"x": "1"})
    assert run(r, [{"ts": 1, "x": "1", "src": "a"}]) == []
