import pytest

from rules import RuleError, match, run, validate


def ssh_rule(threshold=None):
    rule = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
    }
    if threshold is not None:
        rule["threshold"] = threshold
    return rule


def test_spec_example():
    rule = ssh_rule()
    assert match(rule, {"service": "sshd", "msg": "Failed password", "src": "8.8.8.8"})
    assert not match(rule, {"service": "sshd", "msg": "Failed password", "src": "10.0.0.1"})
    assert not match(rule, {"service": "sshd", "msg": "Failed password", "src": "192.168.1.2"})
    assert not match(rule, {"service": "sshd", "msg": "Accepted password", "src": "8.8.8.8"})


def test_plain_run_keeps_input_order_and_alert_schema():
    rule = ssh_rule()
    rule.pop("threshold", None)
    events = [
        {"ts": 10, "service": "sshd", "msg": "Failed password", "src": "b"},
        {"ts": 11, "service": "sshd", "msg": "Accepted password", "src": "a"},
        {"ts": 12, "service": "sshd", "msg": "Failed password", "src": "a"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 10},
        {"title": "SSH brute force", "ts": 12},
    ]


def test_threshold_groups_counts_and_resets_after_an_alert():
    rule = ssh_rule({"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 2, "service": "sshd", "msg": "Failed password", "src": "b"},
        {"ts": 3, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 4, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 5, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 6, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 7, "service": "sshd", "msg": "Failed password", "src": "a"},
    ]
    assert run(rule, events) == [
        {"title": "SSH brute force", "ts": 4, "key": "a"},
        {"title": "SSH brute force", "ts": 7, "key": "a"},
    ]


def test_threshold_uses_a_sliding_window_and_inclusive_boundary():
    rule = ssh_rule({"count": 3, "seconds": 60, "by": "src"})
    base = {"service": "sshd", "msg": "Failed password", "src": "a"}
    assert run(rule, [dict(base, ts=0), dict(base, ts=59), dict(base, ts=60)]) == [
        {"title": "SSH brute force", "ts": 60, "key": "a"}
    ]
    # At t=100, t=0 is outside the window, so only two events remain.
    assert run(rule, [dict(base, ts=0), dict(base, ts=59), dict(base, ts=100)]) == []


def test_threshold_ignores_nonmatches_and_missing_group_fields():
    rule = ssh_rule({"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 2, "service": "sshd", "msg": "Failed password"},
        {"ts": 3, "service": "sshd", "msg": "Accepted password", "src": "a"},
        {"ts": 4, "service": "sshd", "msg": "Failed password", "src": "a"},
        {"ts": 5, "service": "sshd", "msg": "Failed password"},
    ]
    assert run(rule, events) == [{"title": "SSH brute force", "ts": 4, "key": "a"}]


def test_threshold_preserves_integer_group_keys():
    rule = ssh_rule({"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "msg": "Failed password", "src": 22},
        {"ts": 2, "service": "sshd", "msg": "Failed password", "src": "22"},
        {"ts": 3, "service": "sshd", "msg": "Failed password", "src": 22},
    ]
    assert run(rule, events) == [{"title": "SSH brute force", "ts": 3, "key": 22}]


def test_threshold_of_one_still_requires_group_field():
    rule = ssh_rule({"count": 1, "seconds": 0, "by": "src"})
    assert run(rule, [{"ts": 1, "service": "sshd", "msg": "Failed password"}]) == []
    assert run(rule, [{"ts": 1, "service": "sshd", "msg": "Failed password", "src": "a"}]) == [
        {"title": "SSH brute force", "ts": 1, "key": "a"}
    ]


@pytest.mark.parametrize(
    "threshold",
    [
        {}, {"count": 1}, {"count": 1, "seconds": 0},
        {"count": 0, "seconds": 60, "by": "src"},
        {"count": -1, "seconds": 60, "by": "src"},
        {"count": True, "seconds": 60, "by": "src"},
        {"count": "2", "seconds": 60, "by": "src"},
        {"count": 2, "seconds": -1, "by": "src"},
        {"count": 2, "seconds": "60", "by": "src"},
        {"count": 2, "seconds": 60, "by": None},
    ],
)
def test_invalid_thresholds_are_ignored_by_validate(threshold):
    rule = ssh_rule(threshold)
    validate(rule)
    assert match(rule, {"service": "sshd", "msg": "Failed password", "src": "a"})
    with pytest.raises(RuleError):
        run(rule, [])


def test_match_ignores_threshold():
    rule = ssh_rule({"count": 100, "seconds": 1, "by": "src"})
    assert match(rule, {"ts": 1, "service": "sshd", "msg": "Failed password", "src": "a"})
    assert not match(rule, {"ts": 1, "service": "sshd", "msg": "Accepted password", "src": "a"})
