import pytest

from rules import RuleError, match, run, validate


def rule(detection, title="t", threshold=None):
    r = {"title": title, "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


# --- Selections ---

def test_and_keys_and_or_list():
    r = rule({"sel": {"a": "1", "b": ["x", "y"]}, "condition": "sel"})
    assert match(r, {"a": 1, "b": "x"})
    assert match(r, {"a": "1", "b": "Y"})
    assert not match(r, {"a": "1", "b": "z"})
    assert not match(r, {"a": "2", "b": "x"})


def test_list_of_selections():
    r = rule({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert not match(r, {"a": "2", "b": "1"})


def test_all_modifier_list_and_single():
    r = rule({"sel": {"a|all": ["x", "y"]}, "condition": "sel"})
    assert not match(r, {"a": "x and y"})
    r = rule({"sel": {"a|contains|all": ["x", "y"]}, "condition": "sel"})
    assert match(r, {"a": "x and y"})
    assert not match(r, {"a": "x"})
    r = rule({"sel": {"a|all": "x"}, "condition": "sel"})
    assert match(r, {"a": "x"})
    assert not match(r, {"a": "y"})


def test_modifiers():
    r = rule({"sel": {"a|contains": "foo"}, "condition": "sel"})
    assert match(r, {"a": "xxFOOyy"})
    assert not match(r, {"a": "bar"})
    r = rule({"sel": {"a|startswith": ["10.", "192.168."]}, "condition": "sel"})
    assert match(r, {"a": "10.0.0.1"})
    assert match(r, {"a": "192.168.1.1"})
    assert not match(r, {"a": "1.10.0.1"})
    r = rule({"sel": {"a|endswith": ".exe"}, "condition": "sel"})
    assert match(r, {"a": "foo.EXE"})
    assert not match(r, {"a": "exe.txt"})


def test_regex_case_sensitive_and_search():
    r = rule({"sel": {"a|re": r"^Fail\d+"}, "condition": "sel"})
    assert match(r, {"a": "Fail12"})
    assert not match(r, {"a": "fail12"})
    assert not match(r, {"a": "xFail12"})


def test_wildcards():
    r = rule({"sel": {"a": "ab*cd"}, "condition": "sel"})
    assert match(r, {"a": "abcd"})
    assert match(r, {"a": "ABxxCD"})
    assert not match(r, {"a": "abcdx"})
    r = rule({"sel": {"a|contains": "x*y"}, "condition": "sel"})
    assert match(r, {"a": "axxxy"})
    assert match(r, {"a": "xy"})
    r = rule({"sel": {"a|startswith": "a*b"}, "condition": "sel"})
    assert match(r, {"a": "aXXXbYY"})
    assert not match(r, {"a": "zab"})
    r = rule({"sel": {"a|endswith": "a*b"}, "condition": "sel"})
    assert match(r, {"a": "zzzaXXXb"})
    assert not match(r, {"a": "abz"})


def test_none_matching():
    r = rule({"sel": {"a": None}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"a": None})
    assert not match(r, {"a": ""})
    assert not match(r, {"a": "x"})
    r = rule({"sel": {"a": "x"}, "condition": "sel"})
    assert not match(r, {})
    assert not match(r, {"a": None})
    r = rule({"sel": {"a": [None, "x"]}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"a": "x"})


def test_string_conversion():
    r = rule({"sel": {"port": "22"}, "condition": "sel"})
    assert match(r, {"port": 22})
    assert match(r, {"port": "22"})
    assert not match(r, {"port": 222})


# --- Conditions ---

def test_condition_precedence_and_parens():
    det = {
        "a": {"x": "1"},
        "b": {"y": "1"},
        "c": {"z": "1"},
        "condition": "a or b and not c",
    }
    r = rule(det)
    assert match(r, {"x": "1"})
    assert match(r, {"y": "1"})
    assert not match(r, {"y": "1", "z": "1"})
    assert match(r, {"x": "1", "y": "1", "z": "1"})
    det["condition"] = "(a or b) and not c"
    assert not match(r, {"x": "1", "z": "1"})
    det["condition"] = "a OR b AnD NOT c"
    assert match(r, {"x": "1"})


def test_of_patterns():
    det = {
        "sel_a": {"x": "1"},
        "sel_b": {"y": "1"},
        "other": {"z": "1"},
        "condition": "1 of sel_*",
    }
    r = rule(det)
    assert match(r, {"x": "1"})
    assert match(r, {"y": "1"})
    assert not match(r, {"z": "1"})
    det["condition"] = "all of sel_*"
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})
    det["condition"] = "2 of them"
    assert match(r, {"x": "1", "z": "1"})
    assert not match(r, {"x": "1"})
    det["condition"] = "all of them"
    assert match(r, {"x": "1", "y": "1", "z": "1"})
    det["condition"] = "2 of sel_*"
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"x": "1"})


def test_validate_errors():
    validate(rule({"a": {"x": "1"}, "condition": "a"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x|bogus": "1"}, "condition": "a"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x|re": "("}, "condition": "a"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "a and"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "missing"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "1 of nope_*"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "a b"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "(a"}))
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": "1"}, "condition": "0 of them"}))
    with pytest.raises(RuleError):
        validate(rule({}))


def test_match_raises_on_invalid():
    bad = rule({"a": {"x|bogus": "1"}, "condition": "a"})
    with pytest.raises(RuleError):
        match(bad, {})


def test_case_sensitive_selection_names():
    r = rule({"Sel": {"x": "1"}, "condition": "sel"})
    with pytest.raises(RuleError):
        match(r, {"x": "1"})


# --- Run ---

def test_run_without_threshold():
    r = rule({"sel": {"x": "1"}, "condition": "sel"}, title="T")
    events = [
        {"ts": 1, "x": "1"},
        {"ts": 2, "x": "2"},
        {"ts": 3, "x": "1"},
    ]
    assert run(r, events) == [{"title": "T", "ts": 1}, {"title": "T", "ts": 3}]


def test_run_threshold():
    r = rule(
        {"sel": {"service": "sshd"}, "condition": "sel"},
        title="Brute",
        threshold={"count": 3, "seconds": 10, "by": "src"},
    )
    events = [
        {"ts": 1, "service": "sshd", "src": "a"},
        {"ts": 5, "service": "sshd", "src": "a"},
        {"ts": 11, "service": "sshd", "src": "a"},  # 11-1 = 10 <= 10 -> alert
        {"ts": 12, "service": "sshd", "src": "a"},
        {"ts": 15, "service": "sshd", "src": "a"},
        {"ts": 20, "service": "sshd", "src": "a"},  # 20-12 = 8 -> alert
        {"ts": 21, "service": "sshd"},  # no src -> ignored
        {"ts": 21, "service": "sshd", "src": 42},
        {"ts": 21, "service": "sshd", "src": 42},
        {"ts": 21, "service": "sshd", "src": 42},
    ]
    assert run(r, events) == [
        {"title": "Brute", "ts": 11, "key": "a"},
        {"title": "Brute", "ts": 20, "key": "a"},
        {"title": "Brute", "ts": 21, "key": 42},
    ]


def test_run_threshold_window_expiry():
    r = rule(
        {"sel": {"x": "1"}, "condition": "sel"},
        threshold={"count": 2, "seconds": 5, "by": "k"},
    )
    events = [
        {"ts": 0, "x": "1", "k": "a"},
        {"ts": 6, "x": "1", "k": "a"},  # too far from ts 0
        {"ts": 11, "x": "1", "k": "a"},  # 11-6=5 -> alert
    ]
    assert run(r, events) == [{"title": "t", "ts": 11, "key": "a"}]


def test_run_ignores_threshold_for_match():
    r = rule(
        {"sel": {"x": "1"}, "condition": "sel"},
        threshold={"count": 5, "seconds": 1, "by": "k"},
    )
    assert match(r, {"ts": 0, "x": "1", "k": "a"})
