import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


# --- Selections -----------------------------------------------------------


def test_modifiers_and_case():
    r = rule(
        {
            "s1": {"msg|contains": "FAILED"},
            "s2": {"user|startswith": "Adm"},
            "s3": {"path|endswith": ".EXE"},
            "s4": {"cmd|re": "Fail.*pass"},
            "condition": "s1 and s2 and s3 and s4",
        }
    )
    ev = {
        "msg": "login failed here",
        "user": "admin",
        "path": "C:\\x.exe",
        "cmd": "Fail word pass",
    }
    assert match(r, ev)
    assert not match(r, {**ev, "msg": "ok"})
    assert not match(r, {**ev, "cmd": "fail word pass"})  # re is case-sensitive


def test_re_uses_search_not_fullmatch():
    r = rule({"s": {"x|re": r"\d+"}, "condition": "s"})
    assert match(r, {"x": "abc123def"})
    assert not match(r, {"x": "abcdef"})


def test_int_values_compared_as_strings():
    r = rule({"s": {"port": 22}, "condition": "s"})
    assert match(r, {"port": 22})
    assert match(r, {"port": "22"})
    r2 = rule({"s": {"port": "22"}, "condition": "s"})
    assert match(r2, {"port": 22})
    r3 = rule({"s": {"msg|contains": 123}, "condition": "s"})
    assert match(r3, {"msg": 12345})


def test_list_or_and_all():
    r = rule({"s": {"src|startswith": ["10.", "192.168."]}, "condition": "s"})
    assert match(r, {"src": "10.0.0.1"})
    assert match(r, {"src": "192.168.1.2"})
    assert not match(r, {"src": "172.16.0.1"})

    r2 = rule({"s": {"msg|contains|all": ["a", "b"]}, "condition": "s"})
    assert match(r2, {"msg": "xxa yy b"})
    assert not match(r2, {"msg": "only a"})


def test_field_all_without_modifier():
    r = rule({"s": {"x|all": ["a", "a"]}, "condition": "s"})
    assert match(r, {"x": "A"})
    assert match(r, {"x": "a"})
    assert not match(r, {"x": "b"})
    r2 = rule({"s": {"x|all": "a"}, "condition": "s"})
    assert match(r2, {"x": "a"})


def test_selection_list_is_or():
    r = rule(
        {
            "s": [{"a": "1"}, {"b": "2"}],
            "condition": "s",
        }
    )
    assert match(r, {"a": 1})
    assert match(r, {"b": 2})
    assert not match(r, {"a": 2})


def test_wildcards():
    r = rule({"s": {"msg": "fail*password"}, "condition": "s"})
    assert match(r, {"msg": "fail password"})
    assert match(r, {"msg": "failxxpassword"})
    assert not match(r, {"msg": "x fail password"})
    assert match(r, {"msg": "fail_password"})
    assert not match(r, {"msg": "fail"})

    r2 = rule({"s": {"msg|contains": "a*c"}, "condition": "s"})
    assert match(r2, {"msg": "xxabbbc yy"})
    assert not match(r2, {"msg": "xxc yy"})

    r3 = rule({"s": {"msg|startswith": "a*b"}, "condition": "s"})
    assert match(r3, {"msg": "axxxb yyy"})
    assert not match(r3, {"msg": "xxxb"})

    r4 = rule({"s": {"msg|endswith": "a*b"}, "condition": "s"})
    assert match(r4, {"msg": "xxx axxxb"})
    assert not match(r4, {"msg": "axxxb yyy"})

    r5 = rule({"s": {"x": "*"}, "condition": "s"})
    assert match(r5, {"x": ""})
    assert match(r5, {"x": "anything"})
    assert not match(r5, {})


def test_wildcard_literal_chars():
    r = rule({"s": {"x": "a.b*c+d"}, "condition": "s"})
    assert match(r, {"x": "a.bZZc+d"})
    assert match(r, {"x": "a.bc+d"})
    assert not match(r, {"x": "axbZZc+d"})


def test_none_matches_missing_or_none():
    r = rule({"s": {"x": None}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert not match(r, {"x": ""})


def test_missing_field_matches_only_none():
    r = rule({"s": {"x|contains": ""}, "condition": "s"})
    assert not match(r, {})
    assert match(r, {"x": ""})
    r2 = rule({"s": {"x|re": ".*"}, "condition": "s"})
    assert not match(r2, {})


# --- Conditions -----------------------------------------------------------


def test_precedence_and_parens():
    det = {
        "a": {"v": "a"},
        "b": {"v": "b"},
        "c": {"v": "c"},
        "condition": "a or b and not c",
    }
    r = rule(det)
    assert match(r, {"v": "b"})
    assert not match(r, {"v": "c"})
    det["condition"] = "(a or b) and not c"
    assert match(r, {"v": "a"})
    assert not match(r, {"v": "c"})
    det["condition"] = "NOT a AnD b OR c"
    assert not match(r, {"v": "a"})
    assert match(r, {"v": "b"})
    assert match(r, {"v": "c"})


def test_quantifiers():
    det = {
        "sel_a": {"v": "a"},
        "sel_b": {"v": "b"},
        "sel_c": {"v": "c"},
        "other": {"v": "z"},
        "condition": "2 of sel_*",
    }
    r = rule(det)
    assert not match(r, {"v": "a"})
    assert match(r, {"v": "a"}) is False
    # Each selection compares v to its own literal; only one can match at once
    # with v single-valued, so test via fields instead.
    det2 = {
        "sel_a": {"a": "1"},
        "sel_b": {"b": "2"},
        "sel_c": {"c": "3"},
        "other": {"z": "9"},
        "condition": "2 of sel_*",
    }
    r2 = rule(det2)
    assert match(r2, {"a": 1, "b": 2})
    assert not match(r2, {"a": 1})
    assert match(r2, {"a": 1, "b": 2, "c": 3, "z": 9})
    det2["condition"] = "all of sel_*"
    assert match(r2, {"a": 1, "b": 2, "c": 3})
    assert not match(r2, {"a": 1, "b": 2})
    det2["condition"] = "1 of them"
    assert match(r2, {"z": 9})
    det2["condition"] = "4 of them"
    assert match(r2, {"a": 1, "b": 2, "c": 3, "z": 9})
    det2["condition"] = "ALL OF THEM"
    assert not match(r2, {"a": 1, "b": 2, "c": 3})


def test_quantifier_pattern_matching_nothing_is_error():
    r = rule(
        {
            "sel_a": {"a": 1},
            "condition": "1 of nomatch_*",
        }
    )
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"a": 1})


# --- Validation -----------------------------------------------------------


def test_validation_errors():
    bad = [
        rule({"s": {"x|bogus": "1"}, "condition": "s"}),
        rule({"s": {"x|re": "("}, "condition": "s"}),
        rule({"s": {"x": "1"}, "condition": "s and"}),
        rule({"s": {"x": "1"}, "condition": "("}),
        rule({"s": {"x": "1"}, "condition": "unknown"}),
        rule({"s": {"x": "1"}}),
        {"title": "t", "detection": {}},
    ]
    for r in bad:
        with pytest.raises(RuleError):
            validate(r)
        with pytest.raises(RuleError):
            match(r, {})
        with pytest.raises(RuleError):
            run(r, [])


def test_valid_rule_validate_ok():
    validate(rule({"s": {"x": "1"}, "condition": "not (s or s)"}))


# --- Run and thresholds ---------------------------------------------------


def test_run_without_threshold():
    r = {
        "title": "SSH",
        "detection": {
            "s": {"service": "sshd"},
            "condition": "s",
        },
    }
    events = [
        {"service": "sshd", "ts": 1},
        {"service": "cron", "ts": 2},
        {"service": "sshd", "ts": 3},
    ]
    assert run(r, events) == [
        {"title": "SSH", "ts": 1},
        {"title": "SSH", "ts": 3},
    ]


def test_threshold_basic():
    r = {
        "title": "Brute",
        "detection": {"s": {"msg": "fail"}, "condition": "s"},
        "threshold": {"count": 3, "seconds": 10, "by": "src"},
    }
    events = [
        {"msg": "fail", "src": "1.1.1.1", "ts": 0},
        {"msg": "fail", "src": "1.1.1.1", "ts": 5},
        {"msg": "fail", "src": "2.2.2.2", "ts": 6},
        {"msg": "fail", "src": "1.1.1.1", "ts": 10},  # 10-0 <= 10 -> alert
        {"msg": "fail", "src": "1.1.1.1", "ts": 11},
        {"msg": "fail", "src": "1.1.1.1", "ts": 15},
        {"msg": "fail", "src": "1.1.1.1", "ts": 21},  # 21-11=10 -> alert
    ]
    assert run(r, events) == [
        {"title": "Brute", "ts": 10, "key": "1.1.1.1"},
        {"title": "Brute", "ts": 21, "key": "1.1.1.1"},
    ]


def test_threshold_window_expiry_and_missing_by():
    r = {
        "title": "T",
        "detection": {"s": {"x": "1"}, "condition": "s"},
        "threshold": {"count": 2, "seconds": 5, "by": "src"},
    }
    events = [
        {"x": 1, "ts": 0},  # no src -> ignored
        {"x": 1, "src": "a", "ts": 1},
        {"x": 2, "src": "a", "ts": 2},
        {"x": 1, "src": "a", "ts": 10},  # 10-1 > 5, window expired
        {"x": 1, "src": "a", "ts": 12},
    ]
    assert run(r, events) == [{"title": "T", "ts": 12, "key": "a"}]


def test_threshold_integer_key_preserved():
    r = {
        "title": "T",
        "detection": {"s": {"x": "1"}, "condition": "s"},
        "threshold": {"count": 2, "seconds": 10, "by": "user"},
    }
    events = [
        {"x": 1, "user": 42, "ts": 1},
        {"x": 1, "user": 42, "ts": 2},
    ]
    assert run(r, events) == [{"title": "T", "ts": 2, "key": 42}]


def test_match_ignores_threshold():
    r = {
        "title": "T",
        "detection": {"s": {"x": "1"}, "condition": "s"},
        "threshold": {"count": 5, "seconds": 60, "by": "src"},
    }
    assert match(r, {"x": 1})
