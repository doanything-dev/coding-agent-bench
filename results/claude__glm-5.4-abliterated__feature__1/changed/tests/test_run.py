from rules import run


def ev(ts, **fields):
    return {"ts": ts, **fields}


def test_run_without_threshold():
    rule = {
        "title": "t",
        "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
    }
    events = [ev(1, service="sshd"), ev(2, service="cron"), ev(3, service="sshd")]
    assert run(rule, events) == [
        {"title": "t", "ts": 1},
        {"title": "t", "ts": 3},
    ]


def brute_force_rule():
    return {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
        "threshold": {"count": 3, "seconds": 60, "by": "src"},
    }


def test_threshold_groups_and_resets():
    alerts = run(
        brute_force_rule(),
        [
            ev(0, service="sshd", msg="Failed password", src="1.1.1.1"),
            ev(10, service="sshd", msg="Failed password", src="1.1.1.1"),
            ev(20, service="sshd", msg="Failed password", src="1.1.1.1"),  # alert
            ev(30, service="sshd", msg="Failed password", src="1.1.1.1"),
            ev(40, service="sshd", msg="Failed password", src="2.2.2.2"),
            ev(50, service="sshd", msg="Failed password", src="1.1.1.1"),
            ev(60, service="sshd", msg="Failed password", src="1.1.1.1"),  # alert (reset)
            ev(70, service="sshd", msg="Failed password", src="2.2.2.2"),
            ev(80, service="sshd", msg="Accepted password", src="1.1.1.1"),
            ev(90, service="sshd", msg="Failed password", src="2.2.2.2"),  # alert
            ev(95, service="sshd", msg="Failed password", src="2.2.2.2"),
        ],
    )
    assert alerts == [
        {"title": "SSH brute force", "ts": 20, "key": "1.1.1.1"},
        {"title": "SSH brute force", "ts": 60, "key": "1.1.1.1"},
        {"title": "SSH brute force", "ts": 90, "key": "2.2.2.2"},
    ]
    assert run(brute_force_rule(), []) == []


def test_window_boundary_and_expiry():
    rule = {
        "title": "t",
        "detection": {"sel": {"a": 1}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 30, "by": "user"},
    }
    events = [ev(0, a=1, user="u"), ev(29, a=1, user="u"), ev(59, a=1, user="u"),
              ev(60, a=1, user="u")]
    # (0, 29] alerts at 29; then 59 is alone, 60 completes (60-59).
    assert run(rule, events) == [
        {"title": "t", "ts": 29, "key": "u"},
        {"title": "t", "ts": 60, "key": "u"},
    ]
    # 31 seconds later the first event has expired from the window.
    assert run(rule, [ev(0, a=1, user="u"), ev(31, a=1, user="u")]) == []
    # Exactly on the boundary (last - first == seconds) still counts.
    assert run(rule, [ev(0, a=1, user="u"), ev(30, a=1, user="u")]) == [
        {"title": "t", "ts": 30, "key": "u"}
    ]


def test_events_missing_by_are_ignored():
    rule = {
        "title": "t",
        "detection": {"sel": {"a": 1}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "user"},
    }
    events = [
        ev(0, a=1),
        ev(1, a=1),
        ev(2, a=1, user="bob"),
        ev(3, a=1, user="bob"),
    ]
    assert run(rule, events) == [{"title": "t", "ts": 3, "key": "bob"}]


def test_key_is_value_as_in_event():
    rule = {
        "title": "t",
        "detection": {"sel": {"a": 1}, "condition": "sel"},
        "threshold": {"count": 2, "seconds": 60, "by": "port"},
    }
    alerts = run(rule, [ev(0, a=1, port=22), ev(1, a=1, port=22)])
    assert alerts == [{"title": "t", "ts": 1, "key": 22}]


def test_non_matching_never_alerts():
    rule = {
        "title": "t",
        "detection": {"sel": {"a": "x"}, "condition": "sel"},
        "threshold": {"count": 1, "seconds": 60, "by": "user"},
    }
    assert run(rule, [ev(0, a="y", user="u")]) == []
    single = {"title": "t", "detection": {"sel": {"a": "x"}, "condition": "sel"},
               "threshold": {"count": 1, "seconds": 60, "by": "user"}}
    assert run(single, [ev(0, a="x", user="u")]) == [
        {"title": "t", "ts": 0, "key": "u"}
    ]
