from rules import run


def rule(condition="sel", **extra):
    r = {"title": "SSH brute force", "detection": {"sel": {"service": "sshd"}, "condition": condition}}
    r.update(extra)
    return r


def events(*timestamps, **fields):
    return [dict({"service": "sshd", "ts": ts}, **fields) for ts in timestamps]


# 11. without threshold: one alert per matching event, in input order
def test_no_threshold():
    r = rule()
    alerts = run(r, [{"service": "sshd", "ts": 2}, {"service": "cron", "ts": 3}, {"service": "sshd", "ts": 4}])
    assert alerts == [{"title": "SSH brute force", "ts": 2}, {"title": "SSH brute force", "ts": 4}]


def test_threshold_triggers_within_window():
    r = rule(threshold={"count": 3, "seconds": 10, "by": "src"})
    ev = events(0, 1, 2, src="10.0.0.1")
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 2, "key": "10.0.0.1"}]


def test_threshold_window_too_long():
    r = rule(threshold={"count": 3, "seconds": 10, "by": "src"})
    ev = events(0, 5, 16, src="10.0.0.1")
    assert run(r, ev) == []
    ev = events(0, 5, 16, 17, 18, src="10.0.0.1")
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 18, "key": "10.0.0.1"}]


def test_threshold_exactly_seconds_apart():
    r = rule(threshold={"count": 2, "seconds": 10, "by": "src"})
    ev = events(0, 10, src="10.0.0.1")
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 10, "key": "10.0.0.1"}]
    ev = events(0, 11, src="10.0.0.1")
    assert run(r, ev) == []


def test_threshold_groups_by_field():
    r = rule(threshold={"count": 2, "seconds": 60, "by": "src"})
    ev = [
        {"service": "sshd", "ts": 0, "src": "a"},
        {"service": "sshd", "ts": 1, "src": "b"},
        {"service": "sshd", "ts": 2, "src": "a"},
        {"service": "sshd", "ts": 3, "src": "b"},
        {"service": "sshd", "ts": 4, "src": "c"},
    ]
    assert run(r, ev) == [
        {"title": "SSH brute force", "ts": 2, "key": "a"},
        {"title": "SSH brute force", "ts": 3, "key": "b"},
    ]


def test_threshold_ignores_events_without_by_field():
    r = rule(threshold={"count": 2, "seconds": 60, "by": "src"})
    ev = events(0, 1, 2)
    assert run(r, ev) == []
    ev = events(0) + events(1, src="a") + events(2) + events(3, src="a")
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 3, "key": "a"}]


def test_threshold_key_kept_as_in_event():
    r = rule(threshold={"count": 2, "seconds": 60, "by": "user"})
    ev = [{"service": "sshd", "ts": 0, "user": 22}, {"service": "sshd", "ts": 1, "user": 22}]
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 1, "key": 22}]
    ev = [{"service": "sshd", "ts": 0, "user": "22"}, {"service": "sshd", "ts": 1, "user": "22"}]
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 1, "key": "22"}]
    ev = [
        {"service": "sshd", "ts": 0, "user": "root"},
        {"service": "sshd", "ts": 1, "user": 22},
        {"service": "sshd", "ts": 2, "user": "root"},
        {"service": "sshd", "ts": 3, "user": 22},
    ]
    assert run(r, ev) == [
        {"title": "SSH brute force", "ts": 2, "key": "root"},
        {"title": "SSH brute force", "ts": 3, "key": 22},
    ]


def test_group_starts_again_after_alert():
    r = rule(threshold={"count": 3, "seconds": 60, "by": "src"})
    ev = events(0, 1, 2, 3, 4, 5, src="a")
    assert run(r, ev) == [
        {"title": "SSH brute force", "ts": 2, "key": "a"},
        {"title": "SSH brute force", "ts": 5, "key": "a"},
    ]


def test_threshold_only_matching_events_count():
    r = {"title": "SSH brute force", "threshold": {"count": 2, "seconds": 60, "by": "src"},
         "detection": {"sel": {"service": "sshd", "msg|contains": "Failed"},
                       "condition": "sel"}}
    ev = [
        {"service": "sshd", "msg": "Failed password", "ts": 0, "src": "a"},
        {"service": "sshd", "msg": "Accepted password", "ts": 1, "src": "a"},
        {"service": "sshd", "msg": "Failed password", "ts": 2, "src": "a"},
        {"service": "sshd", "msg": "Failed password", "ts": 3, "src": "a"},
    ]
    assert run(r, ev) == [{"title": "SSH brute force", "ts": 2, "key": "a"}]


def test_count_one_alerts_for_every_matching_event():
    r = rule(threshold={"count": 1, "seconds": 0, "by": "src"})
    ev = events(0, 1, 2, src="a")
    assert run(r, ev) == [
        {"title": "SSH brute force", "ts": 0, "key": "a"},
        {"title": "SSH brute force", "ts": 1, "key": "a"},
        {"title": "SSH brute force", "ts": 2, "key": "a"},
    ]


def test_run_accepts_an_iterator():
    r = rule(threshold={"count": 2, "seconds": 60, "by": "src"})
    alerts = run(r, (e for e in events(0, 1, src="a")))
    assert alerts == [{"title": "SSH brute force", "ts": 1, "key": "a"}]
    assert run(rule(), (e for e in events(0, 1))) == [
        {"title": "SSH brute force", "ts": 0},
        {"title": "SSH brute force", "ts": 1},
    ]


def test_no_alert_for_non_matching_events_with_threshold():
    r = rule(threshold={"count": 2, "seconds": 60, "by": "src"})
    ev = [{"service": "cron", "ts": 0, "src": "a"}, {"service": "cron", "ts": 1, "src": "a"}]
    assert run(r, ev) == []
