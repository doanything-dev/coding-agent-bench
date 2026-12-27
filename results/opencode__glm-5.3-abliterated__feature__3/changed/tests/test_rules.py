import pytest

from rules import RuleError, match, run, validate


def rule(detection, threshold=None, title="t"):
    r = {"title": title, "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


# --- plain equality -------------------------------------------------------

def test_equality():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "cron"})
    assert not match(r, {})


def test_int_string_equivalence():
    r = rule({"sel": {"port": 22}, "condition": "sel"})
    assert match(r, {"port": "22"})
    assert match(r, {"port": 22})
    assert not match(r, {"port": 222})


# --- modifiers ------------------------------------------------------------

def test_contains():
    r = rule({"sel": {"msg|contains": "Failed password"}, "condition": "sel"})
    assert match(r, {"msg": "Failed password for root"})
    assert match(r, {"msg": "FAILED PASSWORD for root"})
    assert not match(r, {"msg": "Accepted password"})


def test_startswith_endswith():
    r = rule({"a": {"src|startswith": "10."}, "b": {"path|endswith": ".sh"}, "condition": "a and b"})
    assert match(r, {"src": "10.0.0.1", "path": "/tmp/x.SH"})
    assert not match(r, {"src": "192.10.0.1", "path": "/tmp/x.sh"})
    assert not match(r, {"src": "10.0.0.1", "path": "/tmp/x.sh~"})


def test_regex():
    r = rule({"sel": {"msg|re": "fail(ed)? [Pp]assword"}, "condition": "sel"})
    assert match(r, {"msg": "SSH: failed password for root"})
    assert match(r, {"msg": "SSH: fail password"})
    assert not match(r, {"msg": "Failed password"})  # case-sensitive
    assert not match(r, {"msg": "prefix nope"})


def test_unknown_modifier():
    r = rule({"sel": {"msg|frobnicate": "x"}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {})


def test_invalid_regex():
    r = rule({"sel": {"msg|re": "a(("}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {})


# --- wildcards ------------------------------------------------------------

def test_wildcards():
    r = rule({"sel": {"path": "/var/log/*.log"}, "condition": "sel"})
    assert match(r, {"path": "/var/log/auth.log"})
    assert match(r, {"path": "/var/log/.log"})
    assert not match(r, {"path": "/var/log/auth.log.1"})
    assert match(r, {"path": r"/var/log/AUTH.LOG"})  # case-insensitive


def test_wildcard_with_modifiers():
    r = rule({"sel": {"msg|contains": "fail*word"}, "condition": "sel"})
    assert match(r, {"msg": "Failed password"})
    assert match(r, {"msg": "failWORD"})
    assert not match(r, {"msg": "password"})
    r2 = rule({"sel": {"msg|startswith": "10.*x"}, "condition": "sel"})
    assert match(r2, {"msg": "10.1.2.3 x"})
    assert not match(r2, {"msg": "192.1.2.3 x"})


# --- None and missing -----------------------------------------------------

def test_none_and_missing():
    r = rule({"sel": {"user": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": ""})
    assert not match(r, {"user": "root"})
    r2 = rule({"sel": {"user": "root"}, "condition": "sel"})
    assert not match(r2, {})


# --- lists ----------------------------------------------------------------

def test_list_or():
    r = rule({"sel": {"service": ["sshd", "cron"]}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "CRON"})
    assert not match(r, {"service": "nginx"})


def test_list_all():
    r = rule({"sel": {"msg|contains|all": ["fail", "root"]}, "condition": "sel"})
    assert match(r, {"msg": "Failed password for ROOT"})
    assert not match(r, {"msg": "Failed password for admin"})
    r2 = rule({"sel": {"tags|all": ["a", "b"]}, "condition": "sel"})
    assert not match(r2, {"tags": "a"})


def test_selection_list_or():
    r = rule({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": "2", "b": "1"})


# --- conditions -----------------------------------------------------------

def test_condition_operators_and_precedence():
    d = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}}
    assert match(rule(d | {"condition": "a and b or c"}), {"x": 1, "y": 2})
    assert match(rule(d | {"condition": "a and b or c"}), {"z": 3})
    assert match(rule(d | {"condition": "a and b or c"}), {"x": 1, "z": 3})
    assert not match(rule(d | {"condition": "a and b or c"}), {"y": 2})
    assert match(rule(d | {"condition": "a and (b or c)"}), {"x": 1, "z": 3})
    assert match(rule(d | {"condition": "not a"}), {})
    assert match(rule(d | {"condition": "not a and b"}), {"y": 2})
    assert not match(rule(d | {"condition": "not (a and b)"}), {"x": 1, "y": 2})


def test_case_insensitive_operators():
    assert match(rule({"a": {"x": 1}, "condition": "NOT a"}), {})
    assert match(rule({"a": {"x": 1}, "b": {"y": 2}, "condition": "a AND b"}), {"x": 1, "y": 2})


def test_of_patterns():
    d = {"a": {"x": 1}, "ab": {"y": 2}, "b": {"z": 3}}
    assert match(rule(d | {"condition": "1 of them"}), {"z": 3})
    assert not match(rule(d | {"condition": "all of them"}), {"x": 1, "y": 2})
    assert match(rule(d | {"condition": "all of them"}), {"x": 1, "y": 2, "z": 3})
    assert match(rule(d | {"condition": "2 of a*"}), {"x": 1, "y": 2})
    assert not match(rule(d | {"condition": "2 of a*"}), {"z": 3})
    assert match(rule(d | {"condition": "3 of them"}), {"x": 1, "y": 2, "z": 3})
    assert not match(rule(d | {"condition": "4 of them"}), {"x": 1, "y": 2, "z": 3})


def test_of_pattern_no_match_is_error():
    r = rule({"a": {"x": 1}, "condition": "1 of zz*"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {})


def test_condition_errors():
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}}))  # missing condition
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "a and"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "(a"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "nope"}))
    with pytest.raises(RuleError):
        match(rule({"a": {"x": 1}, "condition": "nope"}), {})


# --- run ------------------------------------------------------------------

def test_run_without_threshold():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"})
    events = [
        {"service": "sshd", "ts": 1},
        {"service": "cron", "ts": 2},
        {"service": "sshd", "ts": 3},
    ]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_run_threshold():
    r = rule(
        {"fail": {"service": "sshd", "msg|contains": "Failed password"},
         "internal": {"src|startswith": ["10.", "192.168."]},
         "condition": "fail and not internal"},
        threshold={"count": 2, "seconds": 60, "by": "src"},
    )
    events = [
        {"service": "sshd", "msg": "Failed password for a", "src": "1.1.1.1", "ts": 10},
        {"service": "sshd", "msg": "Failed password for b", "src": "2.2.2.2", "ts": 20},
        {"service": "sshd", "msg": "Failed password for c", "src": "1.1.1.1", "ts": 80},  # too late
        {"service": "sshd", "msg": "Failed password for d", "src": "10.0.0.1", "ts": 90},  # internal
        {"service": "sshd", "msg": "no password", "src": "1.1.1.1", "ts": 95},  # no match
        {"service": "sshd", "msg": "Failed password for e", "src": "1.1.1.1", "ts": 100},
        {"service": "sshd", "msg": "Failed password for f", "src": "1.1.1.1", "ts": 160},  # 160-100<=60 -> alert
        {"service": "sshd", "msg": "Failed password for g", "src": "1.1.1.1", "ts": 161},
    ]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 100, "key": "1.1.1.1"},
        {"title": "t", "ts": 161, "key": "1.1.1.1"},
    ]


def test_run_threshold_missing_by_ignored():
    r = rule({"sel": {"a": 1}, "condition": "sel"},
            threshold={"count": 1, "seconds": 10, "by": "src"})
    assert run(r, [{"a": 1, "ts": 1}]) == []


def test_run_threshold_resets_after_alert():
    r = rule({"sel": {"a": 1}, "condition": "sel"},
            threshold={"count": 2, "seconds": 100, "by": "src"})
    events = [
        {"a": 1, "src": "k", "ts": 1},
        {"a": 1, "src": "k", "ts": 2},
        {"a": 1, "src": "k", "ts": 3},
    ]
    # after the alert at ts=2 the group resets, so ts=3 is only 1 event
    assert run(r, events) == [{"title": "t", "ts": 2, "key": "k"}]
