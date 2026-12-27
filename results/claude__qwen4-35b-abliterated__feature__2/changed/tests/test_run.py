from rules import RuleError, run


def rule(**detection):
    return {"title": "t", "detection": detection}


def test_run_without_threshold():
    r = rule(sel={"service": "sshd"}, condition="sel")
    events = [{"ts": 1, "service": "sshd"}, {"ts": 2, "service": "cron"},
              {"ts": 3, "service": "sshd"}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_match_ignores_threshold():
    r = {"title": "t",
         "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
         "threshold": {"count": 5, "seconds": 60, "by": "src"}}
    from rules import match
    assert match(r, {"service": "sshd", "src": "10.0.0.1"})


def test_threshold_basic():
    r = {
        "title": "brute",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 5, "service": "sshd", "src": "b"},
        {"ts": 8, "service": "sshd", "src": "a"},   # alert: a, a within 10s
        {"ts": 20, "service": "sshd", "src": "a"},  # group restarted after alert
        {"ts": 25, "service": "sshd", "src": "a"},  # alert: (20, 25) within 10s
    ]
    assert run(r, events) == [
        {"title": "brute", "ts": 8, "key": "a"},
        {"title": "brute", "ts": 25, "key": "a"},
    ]


def test_threshold_window_boundary():
    # last - first <= seconds means an exact difference of seconds fires.
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd", "src": "a"},
              {"ts": 10, "service": "sshd", "src": "a"}]
    assert run(r, events) == [{"title": "t", "ts": 10, "key": "a"}]
    events = [{"ts": 0, "service": "sshd", "src": "a"},
              {"ts": 11, "service": "sshd", "src": "a"}]
    assert run(r, events) == []


def test_threshold_groups_independent():
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd", "src": "a"},
              {"ts": 1, "service": "sshd", "src": "b"},
              {"ts": 2, "service": "sshd", "src": "a"},
              {"ts": 3, "service": "sshd", "src": "b"}]
    assert run(r, events) == [{"title": "t", "ts": 2, "key": "a"},
                              {"title": "t", "ts": 3, "key": "b"}]


def test_threshold_events_without_key_ignored():
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd"},
              {"ts": 1, "service": "sshd", "src": None},
              {"ts": 2, "service": "sshd", "src": "a"},
              {"ts": 3, "service": "sshd", "src": "a"}]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "a"}]


def test_threshold_nonmatching_events_do_not_count():
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 3, "seconds": 100, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd", "src": "a"},
              {"ts": 1, "service": "cron", "src": "a"},
              {"ts": 2, "service": "sshd", "src": "a"},
              {"ts": 3, "service": "sshd", "src": "a"}]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "a"}]


def test_alert_after_group_reset():
    # After an alert the group starts from zero: ts 0 and 5 fire at 5,
    # then ts 6 alone does not re-fire until a second event arrives.
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 10, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd", "src": "a"},
              {"ts": 5, "service": "sshd", "src": "a"},
              {"ts": 6, "service": "sshd", "src": "a"},
              {"ts": 7, "service": "sshd", "src": "a"}]
    assert run(r, events) == [{"title": "t", "ts": 5, "key": "a"},
                              {"title": "t", "ts": 7, "key": "a"}]


def test_key_value_preserved_as_in_event():
    r = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
        "threshold": {"count": 1, "seconds": 60, "by": "src"},
    }
    events = [{"ts": 0, "service": "sshd", "src": "10.0.0.1"}]
    assert run(r, events) == [{"title": "t", "ts": 0, "key": "10.0.0.1"}]


def test_run_validates():
    r = {"title": "t", "detection": {"sel": {"service|bogus": "x"},
                                     "condition": "sel"}}
    try:
        run(r, [])
        assert False, "expected RuleError"
    except RuleError:
        pass