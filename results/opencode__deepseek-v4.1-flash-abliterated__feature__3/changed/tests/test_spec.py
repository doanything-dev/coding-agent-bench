import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "test", "detection": detection}
    r.update(extra)
    return r


def test_selection_modifiers_and_case():
    r = rule({
        "sel": {
            "a|contains": "FAIL",
            "b|startswith": "10.",
            "c|endswith": ".exe",
            "d": 22,
        },
        "condition": "sel",
    })
    assert match(r, {"a": "login Failed now", "b": "10.0.0.1", "c": "run.EXE", "d": "22"})
    assert not match(r, {"a": "login Failed now", "b": "192.168.1.1", "c": "run.exe", "d": 22})


def test_re_case_sensitive_and_search():
    r = rule({"sel": {"msg|re": "Failed.*password"}, "condition": "sel"})
    assert match(r, {"msg": "xx Failed 123 password yy"})
    assert not match(r, {"msg": "failed password"})


def test_list_or_and_all():
    r = rule({
        "sel": {"src|startswith": ["10.", "192.168."]},
        "condition": "sel",
    })
    assert match(r, {"src": "192.168.5.5"})
    assert not match(r, {"src": "172.16.0.1"})

    r = rule({
        "sel": {"tag|all": ["a", "b"]},
        "condition": "sel",
    })
    # A single value cannot equal both strings.
    assert not match(r, {"tag": "a"})

    r = rule({
        "sel": {"tag|contains|all": ["a", "b"]},
        "condition": "sel",
    })
    assert match(r, {"tag": "xaxb"})
    assert not match(r, {"tag": "xaxc"})


def test_selection_list():
    r = rule({
        "sel": [{"a": 1}, {"b": 2}],
        "condition": "sel",
    })
    assert match(r, {"a": 1})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": 2})


def test_wildcards():
    r = rule({
        "sel": {
            "msg|contains": "fail*password",
            "user": "adm*",
            "path|startswith": "/var/*/log",
            "file|endswith": "*.log",
        },
        "condition": "sel",
    })
    assert match(r, {
        "msg": "xx fail 12 password yy",
        "user": "ADMIN",
        "path": "/var/x/log/app",
        "file": "a/b/c.LOG",
    })
    assert not match(r, {
        "msg": "failpassword2",
        "user": "admin",
        "path": "/var/log/app",
        "file": "a.log",
    })
    assert not match(r, {
        "msg": "fail 12 password",
        "user": "admin",
        "path": "/var/nope/app",
        "file": ".log",
    })


def test_none_and_missing():
    r = rule({"sel": {"x": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})
    assert not match(r, {"x": "None"})

    r = rule({"sel": {"x": ""}, "condition": "sel"})
    assert match(r, {"x": ""})
    assert not match(r, {})


def test_conditions_precedence_and_case_insensitivity():
    r = rule({
        "a": {"x": "1"},
        "b": {"x": "2"},
        "c": {"x": "3"},
        "condition": "a OR b AND NOT c",
    })
    assert match(r, {"x": "1"})
    assert match(r, {"x": "2"})
    assert not match(r, {"x": "3"})

    r["detection"]["condition"] = "(a or b) and not c"
    assert match(r, {"x": "1"})
    assert match(r, {"x": "2"})


def test_of_patterns():
    r = rule({
        "sel_a": {"a": "1"},
        "sel_b": {"b": "1"},
        "sel_c": {"c": "1"},
        "condition": "2 of sel_*",
    })
    assert match(r, {"a": "1", "b": "1"})
    assert not match(r, {"a": "1"})

    r["detection"]["condition"] = "all of sel_*"
    assert match(r, {"a": 1, "b": 1, "c": 1})
    assert not match(r, {"a": 1, "b": 1})

    r["detection"]["condition"] = "1 of them"
    assert match(r, {"c": 1})

    r["detection"]["condition"] = "all of them"
    assert not match(r, {"c": 1})


def test_validation_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}}})
    with pytest.raises(RuleError):
        validate(rule({"sel": {"a|bogus": "1"}, "condition": "sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"a|re": "("}, "condition": "sel"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"a": "1"}, "condition": "sel and"}))
    with pytest.raises(RuleError):
        validate(rule({"sel": {"a": "1"}, "condition": "missing"}))
    with pytest.raises(RuleError):
        validate(rule({"sel_a": {"a": "1"}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        match(rule({"sel": {"a|bogus": "1"}, "condition": "sel"}), {"a": "1"})
    with pytest.raises(RuleError):
        run(rule({"sel": {"a|re": "["}, "condition": "sel"}), [])


def test_run_without_threshold():
    r = rule({"sel": {"a": "1"}, "condition": "sel"})
    events = [{"ts": 1, "a": "1"}, {"ts": 2, "a": "2"}, {"ts": 3, "a": 1}]
    assert run(r, events) == [{"title": "test", "ts": 1}, {"title": "test", "ts": 3}]


def test_run_threshold():
    r = rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        threshold={"count": 3, "seconds": 60, "by": "src"},
    )
    events = [
        {"ts": 0, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 100, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 101, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 102, "service": "sshd", "src": "10.0.0.1"},
        {"ts": 103, "service": "sshd", "src": "10.0.0.2"},
        {"ts": 104, "service": "sshd", "src": "10.0.0.2"},
        {"ts": 105, "service": "sshd", "src": "10.0.0.2"},
        {"ts": 106, "service": "sshd"},
        {"ts": 107, "service": "cron", "src": "10.0.0.1"},
    ]
    assert run(r, events) == [
        {"title": "test", "ts": 102, "key": "10.0.0.1"},
        {"title": "test", "ts": 105, "key": "10.0.0.2"},
    ]


def test_run_threshold_resets_after_alert():
    r = rule(
        {"sel": {"x": "1"}, "condition": "sel"},
        threshold={"count": 2, "seconds": 10, "by": "k"},
    )
    events = [
        {"ts": 1, "x": "1", "k": "a"},
        {"ts": 2, "x": "1", "k": "a"},
        {"ts": 3, "x": "1", "k": "a"},
        {"ts": 4, "x": "1", "k": "a"},
    ]
    assert run(r, events) == [
        {"title": "test", "ts": 2, "key": "a"},
        {"title": "test", "ts": 4, "key": "a"},
    ]
