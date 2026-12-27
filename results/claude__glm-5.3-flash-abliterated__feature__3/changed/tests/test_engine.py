import pytest

from rules import RuleError, run


def rule(detection, threshold=None, condition="sel"):
    r = {"title": "Brute force", "detection": dict(detection, condition=condition)}
    if threshold is not None:
        r["threshold"] = threshold
    return r


def test_run_without_threshold_one_alert_per_match():
    r = rule({"sel": {"service": "sshd"}})
    events = [
        {"service": "sshd", "ts": 1},
        {"service": "cron", "ts": 2},
        {"service": "sshd", "ts": 3},
    ]
    assert run(r, events) == [
        {"title": "Brute force", "ts": 1},
        {"title": "Brute force", "ts": 3},
    ]


def test_threshold_groups_by_field():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"service": "sshd", "ts": 1, "src": "a"},
        {"service": "sshd", "ts": 2, "src": "b"},
        {"service": "sshd", "ts": 5, "src": "a"},   # completes group a
        {"service": "sshd", "ts": 6, "src": "b"},   # completes group b
        {"service": "sshd", "ts": 7, "src": "a"},   # window restarted, 1 event
    ]
    assert run(r, events) == [
        {"title": "Brute force", "ts": 5, "key": "a"},
        {"title": "Brute force", "ts": 6, "key": "b"},
    ]


def test_threshold_boundary_is_inclusive():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"service": "sshd", "ts": 0, "src": "a"},
        {"service": "sshd", "ts": 10, "src": "a"},
    ]
    assert run(r, events) == [{"title": "Brute force", "ts": 10, "key": "a"}]


def test_threshold_sliding_window_drops_old_events():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 3, "seconds": 10, "by": "src"})
    events = [
        {"service": "sshd", "ts": 0, "src": "a"},
        {"service": "sshd", "ts": 20, "src": "a"},  # first drops out
        {"service": "sshd", "ts": 21, "src": "a"},
        {"service": "sshd", "ts": 22, "src": "a"},  # 20,21,22 within 10s
    ]
    assert run(r, events) == [{"title": "Brute force", "ts": 22, "key": "a"}]


def test_threshold_events_without_by_field_ignored():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"service": "sshd", "ts": 1},               # ignored
        {"service": "sshd", "ts": 2, "src": "a"},
        {"service": "sshd", "ts": 3, "src": "a"},
    ]
    assert run(r, events) == [{"title": "Brute force", "ts": 3, "key": "a"}]


def test_threshold_key_is_value_as_in_event():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 1, "seconds": 60, "by": "src"})
    events = [{"service": "sshd", "ts": 1, "src": 7}]
    assert run(r, events) == [{"title": "Brute force", "ts": 1, "key": 7}]


def test_threshold_resets_after_alert():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"service": "sshd", "ts": 1, "src": "a"},
        {"service": "sshd", "ts": 2, "src": "a"},   # alert
        {"service": "sshd", "ts": 3, "src": "a"},   # only 1 since reset
    ]
    assert run(r, events) == [{"title": "Brute force", "ts": 2, "key": "a"}]


def test_threshold_key_type_mismatch_groups_separately():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"service": "sshd", "ts": 1, "src": 1},
        {"service": "sshd", "ts": 2, "src": "1"},
    ]
    assert run(r, events) == []


def test_readme_example():
    r = rule(
        {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
        },
        condition="fail and not internal",
        threshold={"count": 5, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "msg": "Failed password for root",
         "src": "8.8.8.8", "ts": i} for i in range(5)
    ]
    events.append({"service": "sshd", "msg": "Failed password for root",
                   "src": "10.0.0.1", "ts": 5})
    assert run(r, events) == [{"title": "Brute force", "ts": 4, "key": "8.8.8.8"}]


def test_invalid_threshold_raises():
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 0, "seconds": 60, "by": "src"})
    with pytest.raises(RuleError):
        run(r, [])
    r = rule({"sel": {"service": "sshd"}},
             threshold={"count": 2, "seconds": -1, "by": "src"})
    with pytest.raises(RuleError):
        run(r, [])
    r = rule({"sel": {"service": "sshd"}}, threshold={"count": 2, "seconds": 60})
    with pytest.raises(RuleError):
        run(r, [])
