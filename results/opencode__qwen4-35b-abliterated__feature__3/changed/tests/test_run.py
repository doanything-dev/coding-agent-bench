from rules import run

RULE = {
    "title": "brute",
    "detection": {"fail": {"service": "sshd"}, "condition": "fail"},
}


def events(n, ts_start=0, service="sshd"):
    return [{"ts": ts_start + i, "service": service} for i in range(n)]


def test_no_threshold_one_alert_per_match_in_order():
    evs = [{"ts": 0, "service": "sshd"}, {"ts": 1, "service": "cron"}, {"ts": 2, "service": "sshd"}]
    assert run(RULE, evs) == [{"title": "brute", "ts": 0}, {"title": "brute", "ts": 2}]


def test_threshold_basic():
    rule = dict(RULE, threshold={"count": 3, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 10, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 20, "service": "sshd", "src": "10.0.0.1"},
    ]
    assert run(rule, evs) == [{"title": "brute", "ts": 20, "key": "10.0.0.1"}]


def test_threshold_window_boundary_inclusive():
    rule = dict(RULE, threshold={"count": 2, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 60, "service": "sshd", "src": "a"},
    ]
    assert run(rule, evs) == [{"title": "brute", "ts": 60, "key": "a"}]


def test_threshold_window_slides():
    rule = dict(RULE, threshold={"count": 3, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 100, "service": "sshd", "src": "a"},
        {"ts": 101, "service": "sshd", "src": "a"},
        {"ts": 102, "service": "sshd", "src": "a"},
    ]
    # ts 0 dropped once spread exceeds 60; alert at 102
    assert run(rule, evs) == [{"title": "brute", "ts": 102, "key": "a"}]


def test_threshold_reset_after_alert():
    rule = dict(RULE, threshold={"count": 2, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 1, "service": "sshd", "src": "a"},   # alert
        {"ts": 2, "service": "sshd", "src": "a"},   # window restarts
        {"ts": 3, "service": "sshd", "src": "a"},   # alert
    ]
    assert run(rule, evs) == [
        {"title": "brute", "ts": 1, "key": "a"},
        {"title": "brute", "ts": 3, "key": "a"},
    ]


def test_threshold_groups_separately():
    rule = dict(RULE, threshold={"count": 2, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 1, "service": "sshd", "src": "b"},
        {"ts": 2, "service": "sshd", "src": "a"},
        {"ts": 3, "service": "sshd", "src": "b"},
    ]
    assert run(rule, evs) == [
        {"title": "brute", "ts": 2, "key": "a"},
        {"title": "brute", "ts": 3, "key": "b"},
    ]


def test_threshold_ignores_events_without_key_field():
    rule = dict(RULE, threshold={"count": 2, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd"},               # no src, ignored
        {"ts": 1, "service": "sshd", "src": None},  # ignored
        {"ts": 2, "service": "sshd", "src": "a"},
        {"ts": 3, "service": "sshd", "src": "a"},
    ]
    assert run(rule, evs) == [{"title": "brute", "ts": 3, "key": "a"}]


def test_threshold_only_matching_events_count():
    rule = dict(RULE, threshold={"count": 3, "seconds": 60, "by": "src"})
    evs = [
        {"ts": 0, "service": "sshd", "src": "a"},
        {"ts": 1, "service": "cron", "src": "a"},   # not a match
        {"ts": 2, "service": "sshd", "src": "a"},
        {"ts": 3, "service": "cron", "src": "a"},   # not a match
        {"ts": 4, "service": "sshd", "src": "a"},
    ]
    assert run(rule, evs) == [{"title": "brute", "ts": 4, "key": "a"}]


def test_threshold_key_kept_as_in_event():
    rule = dict(RULE, threshold={"count": 1, "seconds": 60, "by": "port"})
    evs = [{"ts": 0, "service": "sshd", "port": 22}]
    assert run(rule, evs) == [{"title": "brute", "ts": 0, "key": 22}]