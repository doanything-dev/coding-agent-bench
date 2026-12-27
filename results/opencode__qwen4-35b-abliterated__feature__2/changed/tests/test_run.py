from rules import RuleError, match, run


def make_rule(threshold=None, **detection):
    rule = {"title": "t", "detection": dict(detection)}
    if threshold is not None:
        rule["threshold"] = threshold
    return rule


def test_run_without_threshold_one_alert_per_matching_event():
    rule = make_rule(condition="sel", sel={"service": "sshd"})
    events = [
        {"service": "sshd", "ts": 1},
        {"service": "cron", "ts": 2},
        {"service": "sshd", "ts": 3},
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 1},
        {"title": "t", "ts": 3},
    ]


def test_match_ignores_threshold():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 5, "seconds": 60, "by": "src"},
    )
    assert match(rule, {"service": "sshd", "src": "a", "ts": 1})
    # a single matching event already matches even though the threshold needs 5
    assert match(rule, {"service": "sshd", "src": "a", "ts": 1}) is True


def test_threshold_basic():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "b", "ts": 1},
        {"service": "sshd", "src": "a", "ts": 5},  # group a: 0 and 5, span 5
        {"service": "sshd", "src": "b", "ts": 20},  # group b alone, no alert
    ]
    assert run(rule, events) == [{"title": "t", "ts": 5, "key": "a"}]


def test_threshold_window_is_sliding():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "a", "ts": 100},  # too far from ts=0
        {"service": "sshd", "src": "a", "ts": 101},  # 100 and 101 are close
    ]
    assert run(rule, events) == [{"title": "t", "ts": 101, "key": "a"}]


def test_threshold_span_must_be_within_seconds():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 10, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "a", "ts": 11},  # span 11 > 10
    ]
    assert run(rule, events) == []
    # exactly at the boundary (span == seconds) still alerts
    events2 = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "a", "ts": 10},
    ]
    assert run(rule, events2) == [{"title": "t", "ts": 10, "key": "a"}]


def test_threshold_group_restarts_after_alert():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "a", "ts": 1},  # alert, group resets
        {"service": "sshd", "src": "a", "ts": 2},  # only 1 event since reset
        {"service": "sshd", "src": "a", "ts": 3},  # second event -> alert
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 1, "key": "a"},
        {"title": "t", "ts": 3, "key": "a"},
    ]


def test_threshold_ignores_events_without_by_field():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "ts": 1},  # no src -> ignored
        {"service": "sshd", "src": "a", "ts": 2},
    ]
    assert run(rule, events) == [{"title": "t", "ts": 2, "key": "a"}]


def test_threshold_non_matching_events_do_not_count():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "cron", "src": "a", "ts": 1},  # does not match
        {"service": "sshd", "src": "a", "ts": 2},
    ]
    assert run(rule, events) == [{"title": "t", "ts": 2, "key": "a"}]


def test_threshold_key_is_raw_event_value():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": 10, "ts": 0},
        {"service": "sshd", "src": 10, "ts": 1},
    ]
    alerts = run(rule, events)
    assert alerts == [{"title": "t", "ts": 1, "key": 10}]
    assert alerts[0]["key"] == 10  # integer stays an integer


def test_threshold_groups_are_independent():
    rule = make_rule(
        condition="sel",
        sel={"service": "sshd"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "src": "a", "ts": 0},
        {"service": "sshd", "src": "b", "ts": 1},
        {"service": "sshd", "src": "a", "ts": 2},
        {"service": "sshd", "src": "b", "ts": 3},
    ]
    assert run(rule, events) == [
        {"title": "t", "ts": 2, "key": "a"},
        {"title": "t", "ts": 3, "key": "b"},
    ]


def test_run_returns_alerts_in_input_order():
    rule = make_rule(condition="sel", sel={"service": "sshd"})
    events = [
        {"service": "sshd", "ts": 5},
        {"service": "cron", "ts": 1},
        {"service": "sshd", "ts": 2},
    ]
    assert [a["ts"] for a in run(rule, events)] == [5, 2]


def test_invalid_rules_raise_in_match_and_run():
    bad = {"title": "t", "detection": {"sel": {"service": "sshd"}}}
    for fn in (match, run):
        try:
            if fn is match:
                fn(bad, {"service": "sshd"})
            else:
                fn(bad, [{"service": "sshd", "ts": 0}])
            assert False, "expected RuleError"
        except RuleError:
            pass


def test_rule_error_is_value_error():
    assert issubclass(RuleError, ValueError)
