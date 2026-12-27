import pytest

from rules import RuleError, match, run, validate


def rule_for(field=None, value=None, *, selection=None):
    if selection is None:
        selection = {field: value}
    return {
        "title": "test",
        "detection": {"sel": selection, "condition": "sel"},
    }


@pytest.mark.parametrize(
    ("field", "value", "event", "expected"),
    [
        ("service", 22, {"service": "22"}, True),
        ("service", 22, {"service": 22}, True),
        ("service", "SSH", {"service": "sshd"}, False),
        ("msg", "Failed password", {"msg": "prefix Failed password suffix"}, False),
        ("msg|contains", "FAILED PASSWORD", {"msg": "prefix failed password suffix"}, True),
        ("msg|startswith", "Failed", {"msg": "FAILED password"}, True),
        ("msg|startswith", "password", {"msg": "Failed password"}, False),
        ("msg|endswith", "PASSWORD", {"msg": "Failed password"}, True),
        ("msg|endswith", "Failed", {"msg": "Failed password"}, False),
        ("msg|re", "Failed [a-z]+", {"msg": "x Failed password y"}, True),
        ("msg|re", "Failed", {"msg": "failed"}, False),
        ("msg|re", "^Failed", {"msg": "x Failed"}, False),
        ("msg|contains", ".", {"msg": "literal ."}, True),
        ("msg|contains", ".", {"msg": "anything else"}, False),
        ("service", "ssh*", {"service": "SSH"}, True),
        ("service", "ssh*", {"service": "sshd"}, True),
        ("service", "*ssh*", {"service": "OpenSSH server"}, True),
        ("msg|contains", "failed*word", {"msg": "Failed password"}, True),
        ("msg|startswith", "Failed*", {"msg": "Failed password"}, True),
        ("msg|startswith", "*word", {"msg": "Failed password"}, True),
        ("msg|endswith", "*word", {"msg": "Failed password"}, True),
        ("msg|endswith", "password*", {"msg": "Failed password"}, True),
    ],
)
def test_value_matching(field, value, event, expected):
    assert match(rule_for(field, value), event) is expected


def test_wildcards_only_affect_value_text_not_regex_syntax():
    assert not match(rule_for("msg", "a.c"), {"msg": "abc"})
    assert not match(rule_for("msg|contains", "a.c"), {"msg": "abc"})
    assert not match(rule_for("msg|re", "a*c"), {"msg": "aaab"})


def test_field_list_is_or_and_all_is_and():
    any_rule = rule_for(
        "src|startswith", ["10.", "192.168."]
    )
    assert match(any_rule, {"src": "10.1.2.3"})
    assert not match(any_rule, {"src": "172.16.0.1"})

    all_rule = rule_for("msg|contains|all", ["failed", "password"])
    assert match(all_rule, {"msg": "Failed password"})
    assert not match(all_rule, {"msg": "Failed login"})

    equality_all = rule_for("src|all", ["10.0.0.1", "192.168.0.1"])
    assert not match(equality_all, {"src": "10.0.0.1"})

    wildcard_all = rule_for("msg|contains|all", ["fail*", "*word"])
    assert match(wildcard_all, {"msg": "Failed password"})


    single_all = rule_for("msg|contains|all", "failed")
    assert match(single_all, {"msg": "Failed password"})
    assert not match(single_all, {"msg": "Login succeeded"})


def test_fields_are_anded_and_selection_alternatives_are_ored():
    rule = rule_for(
        None,
        selection=[
            {"service": "sshd", "msg": "Failed password"},
            {"service": "cron", "msg": "Session opened"},
        ],
    )
    assert match(rule, {"service": "sshd", "msg": "Failed password"})
    assert match(rule, {"service": "cron", "msg": "Session opened"})
    assert not match(rule, {"service": "sshd", "msg": "Session opened"})


def test_none_matches_missing_or_null_but_empty_does_not():
    missing = rule_for("src", None)
    assert match(missing, {})
    assert match(missing, {"src": None})
    assert not match(missing, {"src": ""})
    assert not match(rule_for("src", "*"), {})
    assert not match(rule_for("src|contains", "*"), {"src": None})
    assert not match(rule_for("src", "*"), {"src": None})


def test_empty_string_is_not_none():
    assert match(rule_for("src", ""), {"src": ""})
    assert not match(rule_for("src", ""), {})
    assert not match(rule_for("src", ""), {"src": None})


@pytest.mark.parametrize(
    ("condition", "event", "expected"),
    [
        ("a and not b", {"a": 1}, True),
        ("a and not b", {"a": 1, "b": 1}, False),
        ("not a and b", {"b": 1}, True),
        ("not (a and b)", {"a": 1}, True),
        ("not (a and b)", {"a": 1, "b": 1}, False),
        ("a or b and c", {"a": 1}, True),
        ("a or b and c", {"b": 1}, False),
        ("a or b and c", {"b": 1, "c": 1}, True),
        ("(a or b) and c", {"a": 1}, False),
        ("(a or b) and c", {"a": 1, "c": 1}, True),
        ("a AnD NoT b", {"a": 1}, True),
        ("a oR b", {"b": 1}, True),
    ],
)
def test_boolean_conditions(condition, event, expected):
    rule = {
        "title": "test",
        "detection": {
            "a": {"a": 1},
            "b": {"b": 1},
            "c": {"c": 1},
            "condition": condition,
        },
    }
    assert match(rule, event) is expected


def make_quantified_rule(condition):
    return {
        "title": "test",
        "detection": {
            "sel_one": {"a": 1},
            "sel_two": {"b": 1},
            "other": {"c": 1},
            "condition": condition,
        },
    }


@pytest.mark.parametrize(
    ("condition", "event", "expected"),
    [
        ("1 of sel_*", {"a": 1}, True),
        ("1 of sel_*", {"c": 1}, False),
        ("2 of sel_*", {"a": 1, "b": 1}, True),
        ("2 of sel_*", {"a": 1}, False),
        ("3 of them", {"a": 1, "b": 1, "c": 1}, True),
        ("3 of them", {"a": 1, "b": 1}, False),
        ("all of them", {"a": 1, "b": 1, "c": 1}, True),
        ("all of them", {"a": 1, "b": 1}, False),
        ("all of sel_*", {"a": 1, "b": 1}, True),
        ("all of sel_*", {"a": 1, "c": 1}, False),
        ("not 1 of sel_*", {"c": 1}, True),
        ("not 1 of sel_*", {"a": 1}, False),
    ],
)
def test_quantifiers(condition, event, expected):
    assert match(make_quantified_rule(condition), event) is expected


@pytest.mark.parametrize(
    "detection",
    [
        {"sel": {"msg|unknown": "x"}, "condition": "sel"},
        {"sel": {"msg|re|sometimes": "x"}, "condition": "sel"},
        {"sel": {"msg|contains|all|extra": "x"}, "condition": "sel"},
        {"sel": {"msg|re": "["}, "condition": "sel"},
        {"sel": {"msg": "x"}},
        {"sel": {"msg": "x"}, "condition": "missing"},
        {"sel": {"msg": "x"}, "condition": ""},
        {"sel": {"msg": "x"}, "condition": "sel and"},
        {"sel": {"msg": "x"}, "condition": "(sel"},
        {"sel": {"msg": "x"}, "condition": "sel sel"},
        {"sel": {"msg": "x"}, "condition": "sel && other"},
        {"sel": {"msg": "x"}, "condition": "0 of sel_*"},
        {"sel": {"msg": "x"}, "condition": "2 of nope*"},
        {"sel": {"msg": "x"}, "condition": "1 of sel"},
        {"sel": {"msg": "x"}, "condition": "1 of"},
        {"sel": {"msg": "x"}, "condition": "sel()"},
    ],
)
def test_validate_rejects_invalid_rules(detection):
    rule = {"title": "test", "detection": detection}
    with pytest.raises(RuleError):
        validate(rule)
    with pytest.raises(RuleError):
        match(rule, {})
    with pytest.raises(RuleError):
        run(rule, [])


def test_keyword_names_are_case_sensitive_selection_names():
    for name in ("AND", "and", "all", "them"):
        rule = {
            "title": "test",
            "detection": {
                name: {"a": 1},
                "condition": name,
            },
        }
        assert match(rule, {"a": 1})
        assert not match(rule, {"b": 1})


def threshold_rule():
    return {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "condition": "fail",
        },
        "threshold": {"count": 3, "seconds": 60, "by": "src"},
    }


def test_threshold_groups_by_original_value():
    rule = threshold_rule()
    events = [
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": "10.0.0.1"},
        {"ts": 10, "service": "sshd", "msg": "Failed password", "src": 22},
        {"ts": 20, "service": "sshd", "msg": "Failed password", "src": "10.0.0.1"},
        {"ts": 30, "service": "sshd", "msg": "Failed password", "src": 22},
        {"ts": 40, "service": "sshd", "msg": "Failed password", "src": 22},
        {"ts": 50, "service": "sshd", "msg": "Failed password", "src": "10.0.0.1"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 40, "key": 22},
        {"title": "SSH brute force", "ts": 50, "key": "10.0.0.1"},
    ]


def test_threshold_group_starts_from_zero_after_an_alert():
    rule = threshold_rule()
    events = [
        {"ts": ts, "service": "sshd", "msg": "Failed password", "src": "a"}
        for ts in (0, 10, 20, 30, 40)
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 20, "key": "a"}
    ]


def test_threshold_window_uses_first_event_and_nonmatches_do_not_count():
    rule = threshold_rule()
    events = [
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 30, "service": "cron", "msg": "Failed password", "src": "a"},
        {"ts": 59, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 60, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 61, "service": "sshd", "msg": "Failed password", "src": "a"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 60, "key": "a"}
    ]


def test_threshold_ignores_missing_group_field_and_empty_window_expiry():
    rule = threshold_rule()
    rule["threshold"].update(count=2, seconds=0)
    events = [
        {"ts": 0, "service": "sshd", "msg": "Failed password"},
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": None},
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": None},
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 1, "service": "sshd", "msg": "Failed password", "src": "a"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 0, "key": None}
    ]


def test_match_ignores_threshold_and_plain_run_preserves_input_order():
    rule = threshold_rule()
    matching = {"ts": 5, "service": "sshd", "msg": "Failed password", "src": "a"}
    assert match(rule, matching)
    assert run(
        {key: value for key, value in rule.items() if key != "threshold"},
        [matching, {"ts": 7, "service": "cron"}],
    ) == [{"title": "SSH brute force", "ts": 5}]


def test_valid_rule_passes_validation_and_selection_or_list():
    rule = {
        "title": "valid",
        "detection": {
            "sel": [{"a": "one"}, {"a|re": "tw."}],
            "condition": "sel",
        },
    }
    validate(rule)
    assert match(rule, {"a": "two"})
