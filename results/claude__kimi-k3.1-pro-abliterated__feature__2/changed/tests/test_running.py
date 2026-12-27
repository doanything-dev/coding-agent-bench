from rules import match, run


def rule(threshold=None):
    compiled = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
    }
    if threshold is not None:
        compiled["threshold"] = threshold
    return compiled


def failure(ts, src, msg="Failed password"):
    return {"ts": ts, "service": "sshd", "msg": msg, "src": src}


def test_run_without_threshold_returns_one_alert_per_match():
    events = [failure(1, "8.8.8.8"), failure(2, "10.0.0.1"), failure(3, "8.8.4.4", "Accepted password")]
    assert run(rule(), events) == [
        {"title": "SSH brute force", "ts": 1},
    ]


def test_threshold_is_ignored_by_match():
    thresholded = rule({"count": 100, "seconds": 1, "by": "src"})
    assert match(thresholded, failure(1, "8.8.8.8"))
    thresholded["threshold"] = None
    assert match(thresholded, failure(1, "8.8.8.8"))
    thresholded["threshold"] = {"invalid": "settings"}
    assert match(thresholded, failure(1, "8.8.8.8"))


def test_threshold_groups_and_ignores_missing_group_fields():
    thresholded = rule({"count": 3, "seconds": 10, "by": "src"})
    events = [
        failure(0, "8.8.8.8"),
        failure(1, "1.1.1.1"),
        failure(2, "8.8.8.8"),
        failure(3, "9.9.9.9"),
        failure(4, "8.8.8.8"),
        failure(5, "1.1.1.1"),
        failure(6, "1.1.1.1"),
        failure(7, "sshd"),
    ]
    events[3].pop("src")
    events[7].pop("src")
    assert run(thresholded, events) == [
        {"title": "SSH brute force", "ts": 4, "key": "8.8.8.8"},
        {"title": "SSH brute force", "ts": 6, "key": "1.1.1.1"},
    ]


def test_threshold_window_is_inclusive_and_group_resets_after_alert():
    thresholded = rule({"count": 2, "seconds": 10, "by": "src"})
    events = [
        failure(0, "a"),
        failure(10, "a"),
        failure(20, "a"),
        failure(31, "a"),
        failure(40, "a"),
        failure(51, "a"),
    ]
    assert run(thresholded, events) == [
        {"title": "SSH brute force", "ts": 10, "key": "a"},
        {"title": "SSH brute force", "ts": 40, "key": "a"},
    ]


def test_threshold_preserves_integer_group_key():
    thresholded = rule({"count": 2, "seconds": 10, "by": "src"})
    events = [failure(1, 22), failure(2, 22), failure(3, "22"), failure(4, "22")]
    assert run(thresholded, events) == [
        {"title": "SSH brute force", "ts": 2, "key": 22},
        {"title": "SSH brute force", "ts": 4, "key": "22"},
    ]


def test_threshold_finds_a_later_complete_window():
    thresholded = rule({"count": 3, "seconds": 10, "by": "src"})
    events = [failure(ts, "a") for ts in (0, 50, 51, 52)]
    assert run(thresholded, events) == [
        {"title": "SSH brute force", "ts": 52, "key": "a"},
    ]


def test_count_one_alerts_for_every_grouped_match():
    thresholded = rule({"count": 1, "seconds": 0, "by": "src"})
    assert run(thresholded, [failure(1, "a"), failure(2, "a")]) == [
        {"title": "SSH brute force", "ts": 1, "key": "a"},
        {"title": "SSH brute force", "ts": 2, "key": "a"},
    ]


def test_only_matches_count_toward_threshold():
    thresholded = rule({"count": 2, "seconds": 5, "by": "src"})
    events = [failure(1, "a"), failure(2, "a", "Accepted password"), failure(3, "a")]
    assert run(thresholded, events) == [
        {"title": "SSH brute force", "ts": 3, "key": "a"},
    ]
