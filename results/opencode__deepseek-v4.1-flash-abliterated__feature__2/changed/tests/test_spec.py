import pytest

from rules import RuleError, match, run, validate


def make_rule(detection, threshold=None, title="t"):
    rule = {"title": title, "detection": detection}
    if threshold is not None:
        rule["threshold"] = threshold
    return rule


def test_and_or_list_and_all_modifiers():
    rule = make_rule(
        {
            "s": {
                "service": "sshd",
                "msg|contains": "Failed password",
            },
            "condition": "s",
        }
    )
    assert match(rule, {"service": "SSHD", "msg": "xx failed PASSWORD yy"})
    assert not match(rule, {"service": "sshd", "msg": "ok"})

    rule = make_rule({"s": {"src|startswith": ["10.", "192.168."]}, "condition": "s"})
    assert match(rule, {"src": "10.1.2.3"})
    assert match(rule, {"src": "192.168.0.1"})
    assert not match(rule, {"src": "172.16.0.1"})

    rule = make_rule({"s": {"msg|endswith": "failed"}, "condition": "s"})
    assert match(rule, {"msg": "login FAILED"})
    assert not match(rule, {"msg": "failed login"})

    rule = make_rule({"s": {"x|all": [1, "1", "*"]}, "condition": "s"})
    assert match(rule, {"x": 1})
    assert not match(rule, {"x": 2})


def test_list_of_selections_and_boolean_condition_precedence():
    rule = make_rule(
        {
            "sel": [
                {"a": "1"},
                {"b": "2"},
            ],
            "condition": "sel",
        }
    )
    assert match(rule, {"a": 1})
    assert match(rule, {"b": "2"})
    assert not match(rule, {"c": "3"})

    rule = make_rule(
        {
            "fail": {"service": "sshd"},
            "internal": {"src|startswith": "10."},
            "other": {"x": "y"},
            "condition": "fail AND NOT internal OR other",
        }
    )
    assert match(rule, {"service": "sshd", "src": "1.1.1.1"})
    assert not match(rule, {"service": "sshd", "src": "10.0.0.1"})
    assert match(rule, {"service": "sshd", "src": "10.0.0.1", "x": "y"})

    rule = make_rule(
        {
            "a": {"x": "1"},
            "b": {"x": "3"},
            "c": {"y": "1"},
            "condition": "a or b and c",
        }
    )
    assert match(rule, {"x": "1", "y": "0"})  # a or (b and c)
    assert not match(rule, {"x": "3", "y": "0"})

    rule = make_rule(
        {
            "a": {"x": "1"},
            "b": {"x": "3"},
            "c": {"y": "1"},
            "condition": "(a or b) and c",
        }
    )
    assert not match(rule, {"x": "1", "y": "0"})
    assert match(rule, {"x": "1", "y": "1"})


def test_wildcards_and_regex():
    rule = make_rule({"s": {"msg": "fail*"}, "condition": "s"})
    assert match(rule, {"msg": "FAIL"})
    assert match(rule, {"msg": "failed password"})
    assert not match(rule, {"msg": "x failed"})

    rule = make_rule({"s": {"msg|contains": "a*b"}, "condition": "s"})
    assert match(rule, {"msg": "xxa123byy"})
    assert match(rule, {"msg": "ab"})
    assert not match(rule, {"msg": "xxbyy"})

    rule = make_rule({"s": {"msg|startswith": "a*b"}, "condition": "s"})
    assert match(rule, {"msg": "a123bxx"})
    assert not match(rule, {"msg": "xa123b"})

    rule = make_rule({"s": {"msg|endswith": "a*b"}, "condition": "s"})
    assert match(rule, {"msg": "xxa123b"})
    assert not match(rule, {"msg": "a123bxx"})

    rule = make_rule({"s": {"msg|re": "Failed .+"}, "condition": "s"})
    assert match(rule, {"msg": "Failed password"})
    assert not match(rule, {"msg": "failed password"})
    assert match(rule, {"msg": "xx Failed password yy"})

    # With re, * is regex syntax, not a standalone wildcard.
    rule = make_rule({"s": {"msg|re": "a*"}, "condition": "s"})
    assert match(rule, {"msg": "bbb"})

    # Regex with |all must have every pattern match.
    rule = make_rule({"s": {"msg|re|all": ["foo", "bar"]}, "condition": "s"})
    assert match(rule, {"msg": "foo bar"})
    assert not match(rule, {"msg": "foo"})


def test_none_and_string_conversion():
    rule = make_rule({"s": {"x": None}, "condition": "s"})
    assert match(rule, {})
    assert match(rule, {"x": None})
    assert not match(rule, {"x": ""})
    assert not match(rule, {"x": "None"})

    rule = make_rule({"s": {"port": 22}, "condition": "s"})
    assert match(rule, {"port": "22"})
    assert match(rule, {"port": 22})
    assert not match(rule, {})


def test_quantifiers():
    rule = make_rule(
        {
            "sel_a": {"a": "1"},
            "sel_b": {"b": "1"},
            "sel_c": {"c": "1"},
            "other": {"o": "1"},
            "condition": "2 of sel_*",
        }
    )
    assert match(rule, {"a": "1", "b": "1"})
    assert not match(rule, {"a": "1", "o": "1"})
    assert match(rule, {"a": "1", "b": "1", "o": "1"})

    rule = make_rule(
        {
            "sel_a": {"a": "1"},
            "sel_b": {"b": "2"},
            "condition": "all of sel_*",
        }
    )
    assert match(rule, {"a": "1", "b": "2"})
    assert not match(rule, {"a": "1"})

    rule = make_rule(
        {
            "a": {"x": "1"},
            "b": {"x": "2"},
            "condition": "all of them",
        }
    )
    assert not match(rule, {"x": "1"})

    rule = make_rule(
        {
            "a": {"x": "1"},
            "b": {"x": "2"},
            "condition": "1 OF THEM",
        }
    )
    assert match(rule, {"x": "2"})

    rule = make_rule(
        {
            "a": {"x": "1"},
            "b": {"x": "2"},
            "condition": "1 of sel_*",
        }
    )
    with pytest.raises(RuleError):
        match(rule, {"x": "1"})


def test_validate_errors():
    base = {"title": "t"}

    with pytest.raises(RuleError):
        validate({**base, "detection": {"sel": {"x": "1"}}})

    validate({**base, "detection": {"sel": {"x": "1"}, "condition": "sel"}})

    with pytest.raises(RuleError):
        validate(
            {
                **base,
                "detection": {"sel": {"x|bogus": "1"}, "condition": "sel"},
            }
        )
    with pytest.raises(RuleError):
        match(
            {
                **base,
                "detection": {"sel": {"x|re": "("}, "condition": "sel"},
            },
            {"x": "a"},
        )
    for condition in [
        "sel and",
        "and sel",
        "sel sel",
        "(sel",
        "()",
        "unknown",
        "1 of nope*",
        "0 of them",
        "1 of sel",
    ]:
        rule = {
            **base,
            "detection": {"sel": {"x": "1"}, "sel_2": {"x": "2"}, "condition": condition},
        }
        with pytest.raises(RuleError):
            validate(rule)

    # run validates even when there are no events.
    bad = {
        **base,
        "detection": {"sel": {"x|bad": "1"}, "condition": "sel"},
    }
    with pytest.raises(RuleError):
        run(bad, [])


def test_run_without_threshold():
    rule = make_rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        title="SSH",
    )
    events = [
        {"ts": 1, "service": "sshd"},
        {"ts": 2, "service": "cron"},
        {"ts": 3, "service": "sshd"},
    ]
    assert run(rule, events) == [
        {"title": "SSH", "ts": 1},
        {"title": "SSH", "ts": 3},
    ]


def test_run_with_threshold_sliding_window_and_reset():
    rule = make_rule(
        {
            "fail": {"service": "sshd"},
            "internal": {"src|startswith": "10."},
            "condition": "fail and not internal",
        },
        threshold={"count": 3, "seconds": 10, "by": "src"},
        title="brute",
    )
    events = [
        {"ts": 0, "service": "sshd", "src": "1.1.1.1"},
        {"ts": 4, "service": "sshd", "src": "1.1.1.1"},
        {"ts": 11, "service": "sshd", "src": "1.1.1.1"},  # 0 is stale; only 4,11
        {"ts": 14, "service": "sshd", "src": "1.1.1.1"},  # 4,11,14 within 10 -> alert
        {"ts": 15, "service": "sshd", "src": "1.1.1.1"},  # reset, count 1
        {"ts": 16, "service": "sshd", "src": "1.1.1.1"},
        {"ts": 17, "service": "sshd", "src": "1.1.1.1"},  # alert
        {"ts": 18, "service": "sshd", "src": "10.0.0.1"},  # excluded by condition
        {"ts": 19, "service": "sshd"},  # missing by field
        {"ts": 20, "service": "sshd", "src": "2.2.2.2"},
        {"ts": 21, "service": "sshd", "src": "2.2.2.2"},
        {"ts": 26, "service": "sshd", "src": "2.2.2.2"},  # 20,21,26 within 10 -> alert
        {"ts": 31, "service": "sshd", "src": "2.2.2.2"},  # reset
        {"ts": 32, "service": "cron", "src": "3.3.3.3"},
        {"ts": 33, "service": "sshd", "src": "3.3.3.3"},
    ]
    assert run(rule, events) == [
        {"title": "brute", "ts": 14, "key": "1.1.1.1"},
        {"title": "brute", "ts": 17, "key": "1.1.1.1"},
        {"title": "brute", "ts": 26, "key": "2.2.2.2"},
    ]


def test_threshold_exact_seconds_boundary_and_key_type():
    rule = make_rule(
        {"s": {"x": "1"}, "condition": "s"},
        threshold={"count": 2, "seconds": 10, "by": "k"},
    )
    events = [
        {"ts": 0, "x": "1", "k": 5},
        {"ts": 10, "x": "1", "k": 5},  # exactly seconds -> alert
        {"ts": 11, "x": "1", "k": "5"},  # separate group value, alert with string key
        {"ts": 12, "x": "1", "k": "5"},
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 10, "key": 5},
        {"title": "t", "ts": 12, "key": "5"},
    ]
