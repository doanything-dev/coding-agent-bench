import pytest

from rules import RuleError, match, run, validate


def make_rule(detection, threshold=None):
    rule = {"title": "t", "detection": detection}
    if threshold:
        rule["threshold"] = threshold
    return rule


# --- selections -------------------------------------------------------------

def test_plain_equality():
    rule = make_rule({"sel": {"service": "sshd"}, "condition": "sel"})
    assert match(rule, {"service": "sshd"})
    assert not match(rule, {"service": "cron"})


def test_all_keys_must_match():
    rule = make_rule({"sel": {"a": 1, "b": "x"}, "condition": "sel"})
    assert match(rule, {"a": 1, "b": "x"})
    assert not match(rule, {"a": 1})
    assert not match(rule, {"a": 1, "b": "y"})


def test_list_of_values_is_or():
    rule = make_rule({"sel": {"port": [22, 2222]}, "condition": "sel"})
    assert match(rule, {"port": 22})
    assert match(rule, {"port": 2222})
    assert not match(rule, {"port": 80})


def test_all_modifier_requires_every_value():
    rule = make_rule({"sel": {"msg|all": ["a", "a"]}, "condition": "sel"})
    assert match(rule, {"msg": "a"})
    assert not match(rule, {"msg": "b"})
    rule2 = make_rule({"sel": {"msg|contains|all": ["a", "b"]}, "condition": "sel"})
    assert match(rule2, {"msg": "xaybz"})
    assert not match(rule2, {"msg": "xaycz"})


def test_bare_all_without_modifier():
    rule = make_rule({"sel": {"code|all": [200, "200"]}, "condition": "sel"})
    assert match(rule, {"code": "200"})


def test_string_conversion():
    rule = make_rule({"sel": {"port": "22"}, "condition": "sel"})
    assert match(rule, {"port": 22})
    rule2 = make_rule({"sel": {"port": 22}, "condition": "sel"})
    assert match(rule2, {"port": "22"})


def test_case_insensitive():
    rule = make_rule({"sel": {"service": "SSHD"}, "condition": "sel"})
    assert match(rule, {"service": "sshd"})
    rule2 = make_rule({"sel": {"msg|contains": "FAILED"}, "condition": "sel"})
    assert match(rule2, {"msg": "Failed password"})


def test_modifiers():
    contains = make_rule({"sel": {"msg|contains": "Failed"}, "condition": "sel"})
    assert match(contains, {"msg": "Failed password for root"})
    assert not match(contains, {"msg": "accepted for root"})
    starts = make_rule({"sel": {"src|startswith": "10."}, "condition": "sel"})
    assert match(starts, {"src": "10.0.0.1"})
    assert not match(starts, {"src": "192.10.0.1"})
    ends = make_rule({"sel": {"file|endswith": ".exe"}, "condition": "sel"})
    assert match(ends, {"file": "run.exe"})
    assert not match(ends, {"file": "run.exe.bak"})


def test_re_is_case_sensitive_and_search():
    rule = make_rule({"sel": {"msg|re": "F[a-z]il"}, "condition": "sel"})
    assert match(rule, {"msg": "password Failed here"})
    assert not match(rule, {"msg": "password failed here"})


def test_wildcard():
    rule = make_rule({"sel": {"src": "10.*"}, "condition": "sel"})
    assert match(rule, {"src": "10.0.0.1"})
    assert match(rule, {"src": "10."})
    assert not match(rule, {"src": "192.10.0.1"})
    wc = make_rule({"sel": {"msg|contains": "fail*now"}, "condition": "sel"})
    assert match(wc, {"msg": "please fail fast now"})
    assert not match(wc, {"msg": "please fai now"})
    no_wc = make_rule({"sel": {"msg|re": "fail.*now"}, "condition": "sel"})
    assert match(no_wc, {"msg": "fail fast now"})


def test_none_matches_missing_or_none():
    rule = make_rule({"sel": {"user": None}, "condition": "sel"})
    assert match(rule, {})
    assert match(rule, {"user": None})
    assert not match(rule, {"user": ""})
    assert not match(rule, {"user": "root"})
    rule2 = make_rule({"sel": {"user": "root"}, "condition": "sel"})
    assert not match(rule2, {})


def test_selection_list_is_or():
    rule = make_rule(
        {
            "sel": [
                {"service": "sshd"},
                {"service": "cron"},
            ],
            "condition": "sel",
        }
    )
    assert match(rule, {"service": "sshd"})
    assert match(rule, {"service": "cron"})
    assert not match(rule, {"service": "httpd"})


# --- conditions -------------------------------------------------------------

def test_condition_operators_and_precedence():
    det = {
        "a": {"x": 1},
        "b": {"y": 2},
        "c": {"z": 3},
    }
    assert match(make_rule({**det, "condition": "a and not b"}, ), {"x": 1})
    assert not match(make_rule({**det, "condition": "a and not b"}), {"x": 1, "y": 2})
    # and binds tighter than or
    r = make_rule({**det, "condition": "a or b and not c"})
    assert match(r, {"x": 1})
    assert match(r, {"y": 2})
    assert not match(r, {"y": 2, "z": 3})
    # parentheses
    r2 = make_rule({**det, "condition": "(a or b) and not c"})
    assert match(r2, {"y": 2})
    assert not match(r2, {"y": 2, "z": 3})
    # case-insensitive operators
    r3 = make_rule({**det, "condition": "NOT a AND b OR c"})
    assert not match(r3, {"x": 1})
    assert match(r3, {"z": 3})


def test_one_of_and_all_of():
    det = {
        "s1": {"a": 1},
        "s2": {"b": 2},
        "s3": {"c": 3},
    }
    r = make_rule({**det, "condition": "1 of them"})
    assert match(r, {"b": 2})
    assert not match(r, {})
    r_all = make_rule({**det, "condition": "all of them"})
    assert match(r_all, {"a": 1, "b": 2, "c": 3})
    assert not match(r_all, {"a": 1, "b": 2})
    r_n = make_rule({**det, "condition": "2 of them"})
    assert match(r_n, {"a": 1, "c": 3})
    assert not match(r_n, {"a": 1})
    r_pat = make_rule(
        {
            "sel_x1": {"a": 1},
            "sel_x2": {"b": 2},
            "other": {"c": 3},
            "condition": "1 of sel_x*",
        }
    )
    assert match(r_pat, {"a": 1})
    assert not match(r_pat, {"c": 3})


def test_of_is_case_insensitive():
    det = {"s1": {"a": 1}, "s2": {"b": 2}}
    r = make_rule({**det, "condition": "1 OF THEM"})
    assert match(r, {"a": 1})


# --- validation -------------------------------------------------------------

def test_validate_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": 1}}})
    with pytest.raises(RuleError):
        validate({"title": "t"})


def test_validate_unknown_modifier():
    rule = make_rule({"sel": {"a|regex": "x"}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {"a": "x"})


def test_validate_bad_regex():
    rule = make_rule({"sel": {"a|re": "(["}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(rule)


def test_validate_bad_condition():
    for cond in ("a and", "(a", "a b", "of them", "a and )"):
        rule = make_rule({"sel": {"x": 1}, "other": {"y": 2}, "condition": cond})
        with pytest.raises(RuleError):
            validate(rule)


def test_validate_unknown_selection():
    rule = make_rule({"sel": {"a": 1}, "condition": "sel and nope"})
    with pytest.raises(RuleError):
        validate(rule)


def test_validate_empty_of_pattern():
    rule = make_rule({"sel": {"a": 1}, "condition": "1 of nothing*"})
    with pytest.raises(RuleError):
        validate(rule)


# --- running ----------------------------------------------------------------

def test_run_without_threshold():
    rule = make_rule({"sel": {"service": "sshd"}, "condition": "sel"})
    events = [
        {"ts": 1, "service": "sshd"},
        {"ts": 2, "service": "cron"},
        {"ts": 3, "service": "sshd"},
    ]
    assert run(rule, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_threshold_grouping_and_reset():
    rule = make_rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        threshold={"count": 3, "seconds": 60, "by": "src"},
    )
    events = [
        {"ts": 1, "service": "sshd", "src": "a"},
        {"ts": 30, "service": "sshd", "src": "a"},
        {"ts": 60, "service": "sshd", "src": "a"},   # completes 3 within 60 -> alert
        {"ts": 61, "service": "sshd", "src": "a"},   # group reset, count restarts
        {"ts": 62, "service": "sshd", "src": "b"},   # separate group
        {"ts": 200, "service": "sshd", "src": "a"},  # too old, ignored for group a
        {"ts": 201, "service": "sshd", "src": "a"},  # only 2 in window
    ]
    alerts = run(rule, events)
    assert alerts == [{"title": "t", "ts": 60, "key": "a"}]


def test_threshold_exact_window_boundary():
    rule = make_rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 10, "service": "sshd", "src": "a"},  # 10 - 0 <= 10 -> alert
        {"ts": 11, "service": "sshd", "src": "a"},
        {"ts": 22, "service": "sshd", "src": "a"},  # 22 - 11 > 10 -> no alert
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 10, "key": "a"},
    ]


def test_threshold_events_without_by_field_ignored():
    rule = make_rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"ts": 1, "service": "sshd"},
        {"ts": 2, "service": "sshd", "src": "a"},
        {"ts": 3, "service": "sshd", "src": "a"},
    ]
    assert run(rule, events) == [{"title": "t", "ts": 3, "key": "a"}]


def test_threshold_key_preserved_as_is():
    rule = make_rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        threshold={"count": 1, "seconds": 60, "by": "port"},
    )
    events = [{"ts": 5, "service": "sshd", "port": 22}]
    assert run(rule, events) == [{"title": "t", "ts": 5, "key": 22}]
