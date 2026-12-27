import pytest

from rules import RuleError, match, run, validate


def rule(detection, title="t", **extra):
    base = {"title": title, "detection": detection}
    base.update(extra)
    return base


def sel(condition="sel", detection=None, **extra):
    detection = detection if detection is not None else {"sel": {"service": "sshd"}}
    detection["condition"] = condition
    return rule(detection, **extra)


def any_rule(**extra):
    """A rule whose selection matches every event, for threshold tests."""
    return sel(detection={"sel": {"missing": None}}, **extra)


# ---------------------------------------------------------------- selections

def test_equality_string_and_int_are_compared_as_strings():
    r = sel(detection={"sel": {"port": 22}, "condition": "sel"})
    assert match(r, {"port": 22})
    assert match(r, {"port": "22"})
    assert not match(r, {"port": 222})
    assert not match(r, {})


def test_case_insensitive_except_re():
    ci = sel(detection={"sel": {"msg": "FAILED"}, "condition": "sel"})
    assert match(ci, {"msg": "failed"})
    re_sel = sel(detection={"sel": {"msg|re": "FAILED"}, "condition": "sel"})
    assert not match(re_sel, {"msg": "failed"})
    assert match(re_sel, {"msg": "a FAILED b"})


def test_value_lists_are_or():
    r = sel(detection={"sel": {"service": ["sshd", "cron"]}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "CRON"})
    assert not match(r, {"service": "httpd"})


def test_all_modifier_requires_every_value():
    r = sel(detection={"sel": {"msg|contains|all": ["fail", "ssh"]}, "condition": "sel"})
    assert match(r, {"msg": "SSH FAILure"})
    assert not match(r, {"msg": "failure"})
    assert not match(r, {"msg": "ssh only"})


def test_field_all_without_other_modifier():
    r = sel(detection={"sel": {"port|all": [22, "22"]}, "condition": "sel"})
    assert match(r, {"port": 22})
    r2 = sel(detection={"sel": {"port|all": [22, 23]}, "condition": "sel"})
    assert not match(r2, {"port": 22})


def test_multiple_keys_are_anded():
    r = sel(detection={"sel": {"service": "sshd", "src": "10.0.0.1"}, "condition": "sel"})
    assert match(r, {"service": "sshd", "src": "10.0.0.1"})
    assert not match(r, {"service": "sshd", "src": "8.8.8.8"})


def test_selection_list_is_or():
    r = sel(
        detection={
            "sel": [{"service": "sshd"}, {"service": "cron"}],
            "condition": "sel",
        }
    )
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "httpd"})


@pytest.mark.parametrize(
    "mod,value,event,expected",
    [
        ("contains", "Fail", {"m": "password FAILED"}, True),
        ("contains", "Fail", {"m": "password"}, False),
        ("contains", "*", {"m": "anything"}, True),
        ("startswith", "10.", {"m": "10.0.0.1"}, True),
        ("startswith", "10.", {"m": "110.0.0.1"}, False),
        ("endswith", ".01", {"m": "10.0.0.01"}, True),
        ("endswith", ".01", {"m": "10.0.0.010"}, False),
        ("re", "^sshd", {"m": "sshd[1]"}, True),
        ("re", "ssh[d]", {"m": "SSH"}, False),  # case-sensitive
        ("re", "sshd", {"m": "no match"}, False),
    ],
)
def test_modifiers(mod, value, event, expected):
    r = sel(detection={"sel": {"m|" + mod: value}, "condition": "sel"})
    assert match(r, event) is expected


def test_wildcard_with_modifiers():
    r = sel(detection={"sel": {"msg|contains": "fail*word"}, "condition": "sel"})
    assert match(r, {"msg": "Failed password"})
    assert match(r, {"msg": "failword"})
    assert match(r, {"msg": "failure password"})  # 'fail' ... 'ssword'
    assert not match(r, {"msg": "failure only"})


def test_wildcard_matches_zero_chars_and_newlines():
    r = sel(detection={"sel": {"m": "a*b"}, "condition": "sel"})
    assert match(r, {"m": "ab"})
    assert match(r, {"m": "aXb"})
    assert match(r, {"m": "a\nb"})  # DOTALL
    assert not match(r, {"m": "axc"})


def test_wildcard_only_star_is_literal_elsewhere():
    r = sel(detection={"sel": {"m": "a+b"}, "condition": "sel"})
    assert match(r, {"m": "a+b"})
    assert not match(r, {"m": "aab"})


def test_none_matches_missing_or_none_field():
    r = sel(detection={"sel": {"src": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"src": None})
    assert not match(r, {"src": ""})
    assert not match(r, {"src": "x"})


def test_missing_field_matches_nothing_else():
    r = sel(detection={"sel": {"src": "x"}, "condition": "sel"})
    assert not match(r, {})
    assert not match(r, {"src": None})


# ---------------------------------------------------------------- conditions

def test_condition_operators_and_precedence():
    d = {
        "a": {"x": "1"},
        "b": {"y": "1"},
        "c": {"z": "1"},
    }
    e_all = {"x": "1", "y": "1", "z": "1"}
    e_ab = {"x": "1", "y": "1"}
    assert match(sel("a and b or c", d), e_ab)
    assert match(sel("a and b or c", d), e_all)
    assert not match(sel("a and b or c", d), {"y": "1"})
    # not binds tightest: a and not b or c == (a and (not b)) or c
    assert not match(sel("a and not b or c", d), e_ab)
    assert match(sel("a and not b or c", d), {"x": "1", "z": "1"})
    # parentheses: with a False and c True, grouping changes the result
    assert match(sel("a and not b or c", d), {"y": "1", "z": "1"})
    assert not match(sel("a and (not b or c)", d), {"y": "1", "z": "1"})
    assert match(sel("a and (not b or c)", d), {"x": "1", "z": "1"})


def test_condition_operators_case_insensitive_names_not():
    d = {"MySel": {"x": "1"}}
    assert match(sel("NOT NOT MySel", d), {"x": "1"})
    assert match(sel("not not mysel", {"mysel": {"x": "1"}}), {"x": "1"})
    # selection names are case-sensitive
    with pytest.raises(RuleError):
        match(sel("mySel", d), {"x": "1"})


def test_of_them():
    d = {"a": {"x": "1"}, "b": {"y": "1"}, "c": {"z": "1"}}
    assert match(sel("1 of them", d), {"y": "1"})
    assert not match(sel("all of them", d), {"y": "1"})
    assert match(sel("all of them", d), {"x": "1", "y": "1", "z": "1"})
    assert match(sel("2 of them", d), {"x": "1", "y": "1"})
    assert not match(sel("2 of them", d), {"x": "1"})
    assert match(sel("3 of them", d), {"x": "1", "y": "1", "z": "1"})


def test_of_glob_pattern():
    d = {"sel_a": {"x": "1"}, "sel_b": {"y": "1"}, "other": {"z": "1"}}
    assert match(sel("1 of sel_*", d), {"y": "1"})
    assert match(sel("all of sel_*", d), {"x": "1", "y": "1"})
    assert not match(sel("all of sel_*", d), {"x": "1", "z": "1"})
    assert match(sel("1 of oth*", d), {"z": "1"})


def test_of_pattern_matching_nothing_is_error():
    r = sel("1 of nope_*", {"a": {"x": "1"}})
    with pytest.raises(RuleError):
        match(r, {"x": "1"})
    with pytest.raises(RuleError):
        validate(r)


def test_of_requires_positive_integer_or_all():
    r = sel("0 of them", {"a": {"x": "1"}})
    with pytest.raises(RuleError):
        match(r, {"x": "1"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        validate(sel("1.5 of them", {"a": {"x": "1"}}))


# ---------------------------------------------------------------- validation

def test_validate_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "b"}}})  # no condition
    with pytest.raises(RuleError):
        validate({"title": "t"})  # no detection
    with pytest.raises(RuleError):
        validate(sel("a and", {"a": {"x": "1"}}))  # syntax error
    with pytest.raises(RuleError):
        match(sel("a and", {"a": {"x": "1"}}), {})
    with pytest.raises(RuleError):
        validate(sel("unknown", {"a": {"x": "1"}}))  # unknown selection name
    with pytest.raises(RuleError):
        validate(sel("a", {"a": {"x|bogus": "1"}}))  # unknown modifier
    with pytest.raises(RuleError):
        validate(sel("a", {"a": {"x|re": "("}}))  # invalid regex
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"condition": "a"}}, {})  # no selections


def test_run_and_match_raise_rule_error_for_bad_rules():
    with pytest.raises(RuleError):
        run(sel("bogus condition here", {"a": {"x": "1"}}), [])


# ---------------------------------------------------------------- running

def test_run_without_threshold_one_alert_per_match():
    r = sel()
    events = [
        {"ts": 1, "service": "sshd"},
        {"ts": 2, "service": "cron"},
        {"ts": 3, "service": "sshd"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_threshold_groups_by_field():
    r = sel(threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "src": "a"},
        {"ts": 2, "service": "sshd", "src": "b"},
        {"ts": 3, "service": "sshd", "src": "a"},
        {"ts": 4, "service": "sshd", "src": "b"},
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 3, "key": "a"},
        {"title": "t", "ts": 4, "key": "b"},
    ]


def test_run_threshold_window_expiry_and_reset():
    r = any_rule(threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"ts": 0, "src": "a"},
        {"ts": 5, "src": "a"},
        {"ts": 11, "src": "a"},  # 11 - 0 > 10, no alert
        {"ts": 12, "src": "a"},  # 12 - 5 <= 10 -> alert, then reset
        {"ts": 13, "src": "a"},  # group restarted: only 1 event
        {"ts": 14, "src": "a"},
        {"ts": 15, "src": "a"},  # 15 - 13 <= 10 -> alert
    ]
    assert [a["ts"] for a in run(r, events)] == [12, 15]


def test_run_threshold_boundary_is_inclusive():
    r = any_rule(threshold={"count": 2, "seconds": 10, "by": "src"})
    assert [a["ts"] for a in run(r, [{"ts": 0, "src": "a"}, {"ts": 10, "src": "a"}])] == [10]
    assert run(r, [{"ts": 0, "src": "a"}, {"ts": 11, "src": "a"}]) == []


def test_run_threshold_ignores_events_without_by_field():
    r = any_rule(threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [{"ts": 1, "src": "a"}, {"ts": 2}, {"ts": 3, "src": "a"}]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "a"}]


def test_run_threshold_key_is_value_as_in_event():
    r = any_rule(threshold={"count": 1, "seconds": 10, "by": "src"})
    assert run(r, [{"ts": 5, "src": 22}]) == [{"title": "t", "ts": 5, "key": 22}]


def test_run_threshold_no_by_field_groups_everything():
    r = any_rule(threshold={"count": 2, "seconds": 10})
    events = [{"ts": 1, "src": "a"}, {"ts": 5, "src": "b"}, {"ts": 9, "src": "c"}]
    alerts = run(r, events)
    assert len(alerts) == 1
    assert alerts[0]["ts"] == 5 and alerts[0]["key"] is None


def test_run_ignores_threshold_in_match():
    r = sel(threshold={"count": 5, "seconds": 10, "by": "src"})
    assert match(r, {"service": "sshd"}) is True


def test_run_preserves_input_order():
    r = any_rule(threshold={"count": 1, "seconds": 10, "by": "src"})
    events = [{"ts": 3, "src": "a"}, {"ts": 1, "src": "b"}, {"ts": 2, "src": "c"}]
    assert [a["ts"] for a in run(r, events)] == [3, 1, 2]


def test_readme_example():
    r = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
        "threshold": {"count": 5, "seconds": 60, "by": "src"},
    }
    assert match(r, {"service": "sshd", "msg": "Failed password for root", "src": "1.2.3.4"})
    assert not match(r, {"service": "sshd", "msg": "Failed password", "src": "10.0.0.1"})
    assert not match(r, {"service": "cron", "msg": "Failed password", "src": "1.2.3.4"})
    validate(r)
