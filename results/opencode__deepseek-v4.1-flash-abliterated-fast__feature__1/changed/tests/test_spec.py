import pytest

from rules import RuleError, match, run, validate


def rule(detection, title="t", threshold=None):
    r = {"title": title, "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


# --- selections ---

def test_selection_and_or_list_and_all():
    r = rule({"s": {"a": 1, "b": ["x", "y"], "c|contains|all": ["p", "q"]}, "condition": "s"})
    assert match(r, {"a": "1", "b": "Y", "c": "p"}) is False
    assert match(r, {"a": "1", "b": "x", "c": "pq"}) is True
    assert match(r, {"a": "1", "b": "y", "c": "q-p"}) is True
    assert not match(r, {"a": "1", "b": "y", "c": "p"})


def test_selection_list_of_dicts():
    r = rule({"s": [{"a": "1"}, {"b": "2"}], "condition": "s"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": "2"})


def test_modifiers_and_case_insensitivity():
    r = rule({
        "s": {
            "m|contains": "FailED",
            "p|startswith": "SSH",
            "e|endswith": "word",
            "r|re": "F[a-z]+ed$",
        },
        "condition": "s",
    })
    assert match(r, {"m": "a failed login", "p": "sshd", "e": "passWORD", "r": "Failed"})
    assert not match(r, {"m": "x", "p": "sshd", "e": "password", "r": "failed"})


def test_regex_is_search_and_case_sensitive():
    r = rule({"s": {"msg|re": "abc"}, "condition": "s"})
    assert match(r, {"msg": "xxabcxx"})
    assert not match(r, {"msg": "xxABCxx"})


def test_wildcards_with_modifiers():
    r = rule({
        "a": {"v": "foo*bar"},
        "b": {"v|contains": "a*b"},
        "c": {"v|startswith": "pre*mid"},
        "d": {"v|endswith": "x*y"},
        "condition": "a or b or c or d",
    })
    assert match(r, {"v": "fooZZbar"})
    assert match(r, {"v": "FOObar"})
    assert not match(r, {"v": "foobarx"})
    assert match(r, {"v": "zz-aXYZb-zz"})
    assert match(r, {"v": "premid!"})
    assert match(r, {"v": "PREanythingMID"})
    assert match(r, {"v": "anythingx123y"})


def test_wildcard_literal_other_chars():
    r = rule({"s": {"v": "a.b+c"}, "condition": "s"})
    assert match(r, {"v": "a.b+c"})
    assert not match(r, {"v": "axb+c"})


def test_none_and_missing():
    r = rule({"s": {"a": None}, "condition": "s"})
    assert match(r, {"a": None})
    assert match(r, {})
    assert not match(r, {"a": ""})
    assert not match(r, {"a": "None"})
    r2 = rule({"s": {"a": "None"}, "condition": "s"})
    assert not match(r2, {})
    assert not match(r2, {"a": None})
    assert match(r2, {"a": "None"})


def test_string_comparison_for_numbers():
    r = rule({"s": {"port": "22", "other": 22}, "condition": "s"})
    assert match(r, {"port": 22, "other": "22"})


# --- conditions ---

def test_condition_precedence_and_not():
    det = {
        "a": {"x": "1"},
        "b": {"x": "2"},
        "c": {"x": "3"},
        "condition": "a or b and c",
    }
    r = rule(det)
    assert match(r, {"x": "1"})
    assert not match(r, {"x": "2"})
    det["condition"] = "(a or b) and c"
    assert not match(r, {"x": "1"})
    det["condition"] = "not a and b"
    assert match(r, {"x": "2"})
    det["condition"] = "not (a or b)"
    assert match(r, {"x": "3"})


def test_condition_case_insensitive_operators_selection_case_sensitive():
    r = rule({"Sel": {"x": "1"}, "condition": "NOT sel"})
    with pytest.raises(RuleError):
        validate(r)
    assert match(rule({"Sel": {"x": "1"}, "condition": "NOT Sel"}), {"x": "2"})
    assert not match(rule({"Sel": {"x": "1"}, "condition": "NOT Sel"}), {"x": "1"})


def test_of_quantifiers():
    det = {
        "sel_a": {"x": "1"},
        "sel_b": {"x": "2"},
        "sel_c": {"x": "3"},
        "condition": "2 of sel_*",
    }
    r = rule(det)
    assert not match(r, {"x": "1"})
    det["condition"] = "1 of sel_*"
    assert match(r, {"x": "1"})
    assert not match(r, {"x": "4"})
    det["condition"] = "all of sel_*"
    assert not match(r, {"x": "1"})
    det["condition"] = "3 of them"
    assert not match(r, {"x": "1"})
    det["condition"] = "all of them"
    assert not match(r, {"x": "1"})


def test_validation_errors():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a": "b"}}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a|nope": "b"}, "condition": "s"}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a|re": "["}, "condition": "s"}})
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "b"}, "condition": "s and"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "b"}, "condition": "missing"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "b"}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "b"}, "condition": "(s"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": "b"}, "condition": "0 of s"}))

    bad = {"title": "t", "detection": {"s": {"a": "b"}, "condition": "s"}}
    bad["detection"]["s"]["a|bad"] = "x"
    with pytest.raises(RuleError):
        match(bad, {"a": "b"})
    with pytest.raises(RuleError):
        run(bad, [{"ts": 1, "a": "b"}])


def test_field_all_without_modifier():
    r = rule({"s": {"tag": ["a", "b"]}, "condition": "s"})
    assert match(r, {"tag": "a"})
    r_all = rule({"s": {"tag|all": ["a", "b"]}, "condition": "s"})
    assert not match(r_all, {"tag": "a"})
    r_wild = rule({"s": {"tag|all": ["a*", "*b"]}, "condition": "s"})
    assert match(r_wild, {"tag": "ab"})
    assert not match(r_wild, {"tag": "ac"})


# --- run / threshold ---

def test_run_without_threshold():
    r = rule({"s": {"x": "1"}, "condition": "s"}, title="hit", threshold={"count": 99, "seconds": 1, "by": "y"})
    # threshold is ignored for matching but used in run
    events = [{"ts": 1, "x": "1", "y": "a"}, {"ts": 2, "x": "0", "y": "a"}]
    # threshold present so only one event, no alert
    assert run(r, events) == []


def test_run_no_threshold_alerts():
    r = rule({"s": {"x": "1"}, "condition": "s"}, title="hit")
    events = [{"ts": 1, "x": "1"}, {"ts": 2, "x": "0"}, {"ts": 3, "x": "1"}]
    assert run(r, events) == [{"title": "hit", "ts": 1}, {"title": "hit", "ts": 3}]


def test_threshold_group_window_reset_and_missing_by():
    r = rule(
        {"s": {"msg": "fail"}, "condition": "s"},
        title="bf",
        threshold={"count": 3, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 0, "src": "a", "msg": "fail"},
        {"ts": 5, "src": "a", "msg": "fail"},
        {"ts": 6, "src": "b", "msg": "fail"},
        {"ts": 10, "src": "a", "msg": "fail"},  # a: 0,5,10 -> alert at 10
        {"ts": 11, "src": "a", "msg": "fail"},  # fresh group
        {"ts": 12, "src": "a", "msg": "fail"},
        {"ts": 13, "src": "a", "msg": "fail"},  # alert at 13
        {"ts": 14, "msg": "fail"},  # missing by ignored
        {"ts": 15, "src": "a", "msg": "ok"},
        {"ts": 16, "src": "a", "msg": "fail"},
        {"ts": 17, "src": "a", "msg": "fail"},
    ]
    alert = run(r, events)
    assert alert == [
        {"title": "bf", "ts": 10, "key": "a"},
        {"title": "bf", "ts": 13, "key": "a"},
    ]


def test_threshold_old_events_dropped_and_key_preserved():
    r = rule(
        {"s": {"x": "1"}, "condition": "s"},
        title="t",
        threshold={"count": 2, "seconds": 5, "by": "k"},
    )
    events = [
        {"ts": 0, "x": "1", "k": 7},
        {"ts": 10, "x": "1", "k": 7},
        {"ts": 12, "x": "1", "k": 7},  # 10,12 within 5 -> alert key int 7
    ]
    assert run(r, events) == [{"title": "t", "ts": 12, "key": 7}]
