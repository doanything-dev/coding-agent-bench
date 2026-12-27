import pytest

from rules import RuleError, match, run, validate


def test_basic_match_still_works():
    rule = {"title": "t", "detection": {"sel": {"service": "sshd"}, "condition": "sel"}}
    assert match(rule, {"service": "sshd"})
    assert not match(rule, {"service": "cron"})


def test_match_returns_bool():
    rule = {"title": "t", "detection": {"sel": {"a": "1"}, "condition": "sel"}}
    assert match(rule, {"a": "1"}) is True
    assert match(rule, {"a": "2"}) is False


# --- item 10: match ignores threshold ---

def test_match_ignores_threshold():
    rule = {
        "title": "t",
        "detection": {"sel": {"a": "1"}, "condition": "sel"},
        "threshold": {"count": 5, "seconds": 60, "by": "src"},
    }
    assert match(rule, {"a": "1", "ts": 1})


# --- item 11: run without threshold ---

def test_run_without_threshold():
    rule = {"title": "T", "detection": {"sel": {"a": "1"}, "condition": "sel"}}
    events = [{"a": "1", "ts": 3}, {"a": "2", "ts": 4}, {"a": "1", "ts": 9}]
    assert run(rule, events) == [{"title": "T", "ts": 3}, {"title": "T", "ts": 9}]


# --- item 11: run with threshold ---

def threshold_rule():
    return {
        "title": "Brute",
        "detection": {"sel": {"a": "1"}, "condition": "sel"},
        "threshold": {"count": 3, "seconds": 60, "by": "src"},
    }


def test_threshold_alert_on_third_within_window():
    events = [
        {"a": "1", "ts": 1, "src": "10.0.0.1"},
        {"a": "1", "ts": 30, "src": "10.0.0.1"},
        {"a": "1", "ts": 61, "src": "10.0.0.1"},  # 61 - 1 <= 60 -> alert
    ]
    assert run(threshold_rule(), events) == [
        {"title": "Brute", "ts": 61, "key": "10.0.0.1"}
    ]


def test_threshold_window_boundary():
    events = [
        {"a": "1", "ts": 0, "src": "h1"},
        {"a": "1", "ts": 60, "src": "h1"},  # 60 - 0 = 60 <= 60: alert already
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [{"title": "Brute", "ts": 60, "key": "h1"}]

    events = [
        {"a": "1", "ts": 0, "src": "h1"},
        {"a": "1", "ts": 61, "src": "h1"},
    ]
    assert run(rule, events) == []


def test_threshold_old_events_expire():
    events = [
        {"a": "1", "ts": 0, "src": "h1"},
        {"a": "1", "ts": 100, "src": "h1"},
        {"a": "1", "ts": 150, "src": "h1"},  # 150 - 100 <= 60 with count 2
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [{"title": "Brute", "ts": 150, "key": "h1"}]


def test_threshold_groups_are_independent():
    events = [
        {"a": "1", "ts": 1, "src": "h1"},
        {"a": "1", "ts": 2, "src": "h2"},
        {"a": "1", "ts": 3, "src": "h1"},
        {"a": "1", "ts": 4, "src": "h2"},
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [
        {"title": "Brute", "ts": 3, "key": "h1"},
        {"title": "Brute", "ts": 4, "key": "h2"},
    ]


def test_threshold_restarts_after_alert():
    events = [
        {"a": "1", "ts": 1, "src": "h1"},
        {"a": "1", "ts": 2, "src": "h1"},  # alert (2 - 1 <= 60)
        {"a": "1", "ts": 3, "src": "h1"},
        {"a": "1", "ts": 4, "src": "h1"},  # alert again from zero
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [
        {"title": "Brute", "ts": 2, "key": "h1"},
        {"title": "Brute", "ts": 4, "key": "h1"},
    ]


def test_threshold_events_without_by_field_ignored():
    events = [
        {"a": "1", "ts": 1},
        {"a": "1", "ts": 2, "src": "h1"},
        {"a": "1", "ts": 3, "src": "h1"},
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [{"title": "Brute", "ts": 3, "key": "h1"}]


def test_threshold_key_is_value_as_in_event():
    events = [{"a": "1", "ts": 1, "src": 10}, {"a": "1", "ts": 2, "src": 10}]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    assert run(rule, events) == [{"title": "Brute", "ts": 2, "key": 10}]


def test_threshold_events_must_be_in_order():
    events = [
        {"a": "1", "ts": 10, "src": "h1"},
        {"a": "1", "ts": 5, "src": "h1"},
        {"a": "1", "ts": 20, "src": "h1"},
    ]
    rule = threshold_rule()
    rule["threshold"]["count"] = 2
    # 5 arrives after 10; 10 still in window so 5-10 <= 60 -> alert at 5
    alerts = run(rule, events)
    assert alerts == [{"title": "Brute", "ts": 5, "key": "h1"}]


def test_run_empty_events():
    assert run(threshold_rule(), []) == []


def test_validate_ok():
    validate(threshold_rule())  # does not raise
