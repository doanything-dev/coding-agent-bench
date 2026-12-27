"""match/run behaviour and thresholds (SPEC.md rules 10-11)."""

import pytest

from rules import RuleError, match, run


def test_match_ignores_threshold():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 100, "seconds": 1, "by": "src"},
    }
    assert match(rule, {"x": "1", "src": "a"}) is True


def test_run_without_threshold_one_alert_per_matching_event():
    rule = {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "sel"}}
    events = [
        {"ts": 0, "x": "1"},
        {"ts": 1, "x": "2"},
        {"ts": 2, "x": "1"},
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 0},
        {"title": "t", "ts": 2},
    ]


def test_run_empty_events():
    rule = {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "sel"}}
    assert run(rule, []) == []


def test_threshold_basic():
    rule = {
        "title": "SSH brute force",
        "detection": {
            "sel": {"service": "sshd", "msg|contains": "Failed password"},
            "condition": "sel",
        },
        "threshold": {"count": 3, "seconds": 60, "by": "src"},
    }
    events = [
        {"ts": 0, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 10, "service": "sshd", "msg": "Failed password", "src": "b"},
        {"ts": 20, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 30, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 40, "service": "sshd", "msg": "ok", "src": "a"},
        {"ts": 50, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 80, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 100, "service": "sshd", "msg": "Failed password", "src": "a"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 30, "key": "a"},
        {"title": "SSH brute force", "ts": 100, "key": "a"},
    ]


def test_threshold_events_without_by_field_ignored():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    events = [{"ts": 0, "x": "1"}, {"ts": 1, "x": "1"}, {"ts": 2, "x": "1", "src": "a"}]
    assert run(rule, events) == []


def test_threshold_groups_are_independent():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    events = [
        {"ts": 0, "x": "1", "src": "a"},
        {"ts": 1, "x": "1", "src": "b"},
        {"ts": 2, "x": "1", "src": "a"},
        {"ts": 3, "x": "1", "src": "b"},
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 2, "key": "a"},
        {"title": "t", "ts": 3, "key": "b"},
    ]


def test_threshold_boundary_seconds():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    # exactly seconds apart: last ts - first ts <= seconds -> alert
    assert run(rule, [{"ts": 0, "x": "1", "src": "a"},
                      {"ts": 60, "x": "1", "src": "a"}]) == [
        {"title": "t", "ts": 60, "key": "a"}
    ]
    # one second over the window: restart
    assert run(rule, [{"ts": 0, "x": "1", "src": "a"},
                      {"ts": 61, "x": "1", "src": "a"}]) == []


def test_threshold_key_is_event_value_verbatim():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    events = [{"ts": 0, "x": "1", "src": 5}, {"ts": 1, "x": "1", "src": 5}]
    assert run(rule, events) == [{"title": "t", "ts": 1, "key": 5}]


def test_threshold_non_matching_events_dont_count():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    events = [
        {"ts": 0, "x": "1", "src": "a"},
        {"ts": 1, "x": "2", "src": "a"},   # doesn't match
        {"ts": 2, "x": "1", "src": "a"},
    ]
    # window from ts 0 to ts 2 is within 60s and there are 2 matching events
    assert run(rule, events) == [{"title": "t", "ts": 2, "key": "a"}]


def test_threshold_after_alert_group_restarts():
    rule = {
        "title": "t",
        "detection": {"sel": {"x": "1"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "src"},
    }
    events = [
        {"ts": 0, "x": "1", "src": "a"},
        {"ts": 1, "x": "1", "src": "a"},   # alert
        {"ts": 2, "x": "1", "src": "a"},   # group restarted, count 1
        {"ts": 3, "x": "1", "src": "a"},   # alert
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 1, "key": "a"},
        {"title": "t", "ts": 3, "key": "a"},
    ]


def test_threshold_invalid_values():
    base = {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "sel"}}
    for threshold in (
        {"count": 2, "seconds": 60},          # no by
        {"seconds": 60, "by": "src"},         # no count
        {"count": 2, "by": "src"},            # no seconds
        {"count": 0, "seconds": 60, "by": "s"},
        {"count": -1, "seconds": 60, "by": "s"},
        {"count": 2, "seconds": -1, "by": "s"},
        {"count": "2", "seconds": 60, "by": "s"},
        {"count": 2, "seconds": 60, "by": 5},
        "not a dict",
    ):
        rule = dict(base, threshold=threshold)
        with pytest.raises(RuleError):
            run(rule, [{"x": "1", "ts": 0, "src": "s"}])


def test_run_input_order_preserved():
    rule = {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "sel"}}
    events = [{"ts": 5, "x": "1"}, {"ts": 3, "x": "1"}, {"ts": 9, "x": "1"}]
    assert [a["ts"] for a in run(rule, events)] == [5, 3, 9]