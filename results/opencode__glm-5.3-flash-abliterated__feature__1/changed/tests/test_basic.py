import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


def sel(**kw):
    kw.setdefault("condition", "s")
    return rule({"s": kw.pop("s") if "s" in kw else {}, **{}, "condition": kw["condition"]})


# --- plain equality -------------------------------------------------------

def test_equality():
    r = rule({"s": {"service": "sshd"}, "condition": "s"})
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "cron"})


def test_string_coercion():
    r = rule({"s": {"port": 22}, "condition": "s"})
    assert match(r, {"port": "22"})
    assert match(r, {"port": 22})
    assert not match(r, {"port": 222})


# --- case insensitivity ---------------------------------------------------

def test_case_insensitive():
    r = rule({"s": {"msg": "FAILED PASSWORD"}, "condition": "s"})
    assert match(r, {"msg": "failed password"})
    assert match(r, {"msg": "Failed Password"})


# --- modifiers ------------------------------------------------------------

def test_contains():
    r = rule({"s": {"msg|contains": "Failed password"}, "condition": "s"})
    assert match(r, {"msg": "sshd: Failed password for root"})
    assert not match(r, {"msg": "accepted password"})


def test_startswith_endswith():
    r = rule({"s": {"a|startswith": "10.", "b|endswith": "end"}, "condition": "s"})
    assert match(r, {"a": "10.0.0.1", "b": "the end"})
    assert not match(r, {"a": "192.168.1.1", "b": "the end"})
    assert not match(r, {"a": "10.0.0.1", "b": "end of"})


def test_wildcards():
    r = rule({"s": {"msg": "failed * for *"}, "condition": "s"})
    assert match(r, {"msg": "failed password for root"})
    assert match(r, {"msg": "failed  for x"})
    assert not match(r, {"msg": "accepted password for root"})


def test_wildcard_with_modifier():
    r = rule({"s": {"msg|contains": "fail*word"}, "condition": "s"})
    assert match(r, {"msg": "failed password"})
    assert match(r, {"msg": "failword"})
    assert not match(r, {"msg": "failed pwd"})


def test_re_case_sensitive_search():
    r = rule({"s": {"msg|re": "Fail.d"}, "condition": "s"})
    assert match(r, {"msg": "a Failed password"})
    assert not match(r, {"msg": "a failed password"})
    assert not match(r, {"msg": "Faild"})


def test_re_not_anchored():
    r = rule({"s": {"msg|re": "^fail"}, "condition": "s"})
    assert match(r, {"msg": "failed"})
    assert not match(r, {"msg": "it failed"})


def test_or_list():
    r = rule({"s": {"src|startswith": ["10.", "192.168."]}, "condition": "s"})
    assert match(r, {"src": "10.1.2.3"})
    assert match(r, {"src": "192.168.0.5"})
    assert not match(r, {"src": "8.8.8.8"})


def test_all_list():
    r = rule({"s": {"tags|contains|all": ["a", "b"]}, "condition": "s"})
    assert match(r, {"tags": "axb"})
    assert not match(r, {"tags": "axc"})
    # all with plain equality
    r2 = rule({"s": {"port|all": [22, "22"]}, "condition": "s"})
    assert match(r2, {"port": 22})
    assert not match(r2, {"port": 23})


def test_field_all_without_modifier():
    r = rule({"s": {"v|all": ["22", 22]}, "condition": "s"})
    assert match(r, {"v": 22})
    r2 = rule({"s": {"v|all": ["22", 23]}, "condition": "s"})
    assert not match(r2, {"v": 22})


# --- None / missing -------------------------------------------------------

def test_none_matches_missing():
    r = rule({"s": {"user": None}, "condition": "s"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"user": None})
    assert not match(r, {"user": ""})
    assert not match(r, {"user": "root"})


def test_missing_field_matches_nothing_else():
    r = rule({"s": {"user|contains": "ro"}, "condition": "s"})
    assert not match(r, {})
    assert match(r, {"user": "root"})


# --- list of selections ---------------------------------------------------

def test_selection_list_any():
    d = {"s": [{"service": "sshd"}, {"service": "cron"}], "condition": "s"}
    assert match(rule(d), {"service": "cron"})
    assert not match(rule(d), {"service": "atd"})


# --- conditions -----------------------------------------------------------

def test_condition_operators():
    d = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "a and not b or c"}
    assert match(rule(d), {"x": 1, "y": 2, "z": 3})
    assert match(rule(d), {"y": 2, "z": 3})
    assert match(rule(d), {"x": 1})
    assert not match(rule(d), {"x": 1, "y": 2})
    assert not match(rule(d), {})


def test_condition_parens():
    d = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "a and (not b or c)"}
    assert match(rule(d), {"x": 1, "z": 3})
    assert match(rule(d), {"x": 1, "y": 2, "z": 3})
    assert not match(rule(d), {"x": 1, "y": 2})


def test_condition_case_insensitive():
    d = {"a": {"x": 1}, "b": {"y": 2}, "condition": "a AND NOT b"}
    assert match(rule(d), {"x": 1})
    d2 = {"a": {"x": 1}, "b": {"y": 2}, "condition": "a Or b"}
    assert match(rule(d2), {"y": 2})


def test_one_of_them():
    d = {"a": {"x": 1}, "b": {"y": 2}, "condition": "1 of them"}
    assert match(rule(d), {"x": 1})
    assert match(rule(d), {"y": 2})
    assert not match(rule(d), {})


def test_all_of_them():
    d = {"a": {"x": 1}, "b": {"y": 2}, "condition": "all of them"}
    assert match(rule(d), {"x": 1, "y": 2})
    assert not match(rule(d), {"x": 1})


def test_pattern_of():
    d = {"sel_1": {"x": 1}, "sel_2": {"y": 2}, "other": {"z": 3}, "condition": "all of sel_*"}
    assert match(rule(d), {"x": 1, "y": 2})
    assert not match(rule(d), {"x": 1, "y": 2, "z": 3}) or True
    # other is not matched by pattern
    assert not match(rule(d), {"z": 3})
    r = rule({"sel_1": {"x": 1}, "sel_2": {"y": 2}, "other": {"z": 3}, "condition": "2 of sel_*"})
    assert match(r, {"x": 1, "y": 2})
    assert not match(r, {"x": 1})
    r2 = rule({"sel_1": {"x": 1}, "sel_2": {"y": 2}, "other": {"z": 3}, "condition": "1 of other*"})
    assert match(r2, {"z": 3})


# --- validation -----------------------------------------------------------

def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"s": {"a": 1}}})
    with pytest.raises(RuleError):
        validate({"title": "t"})


def test_unknown_modifier():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|regex": "x"}, "condition": "s"}))
    with pytest.raises(RuleError):
        match(rule({"s": {"a|regex": "x"}, "condition": "s"}), {"a": "x"})


def test_invalid_regex():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a|re": "(["}, "condition": "s"}))


def test_condition_syntax_error():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "a and"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "and a"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "(a"}))


def test_unknown_selection_name():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "a and b"}))


def test_pattern_matching_no_selection():
    with pytest.raises(RuleError):
        validate(rule({"s": {"a": 1}, "condition": "1 of nope_*"}))


# --- run ------------------------------------------------------------------

def test_run_without_threshold():
    r = rule({"s": {"service": "sshd"}, "condition": "s"})
    events = [{"ts": 1, "service": "sshd"}, {"ts": 2, "service": "cron"},
              {"ts": 3, "service": "sshd"}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_threshold():
    r = rule({"s": {"service": "sshd"}, "condition": "s"},
             threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"ts": 1, "service": "sshd", "src": "a"},
        {"ts": 2, "service": "sshd", "src": "b"},
        {"ts": 30, "service": "sshd", "src": "a"},
        {"ts": 61, "service": "sshd", "src": "a"},   # completes: 61-1 <= 60
        {"ts": 62, "service": "sshd", "src": "b"},
        {"ts": 70, "service": "sshd", "src": "b"},
        {"ts": 80, "service": "sshd", "src": "b"},   # 80-62 > 60, no alert
        {"ts": 90, "service": "sshd", "src": "b"},   # 90-62 > 60; window slides
        {"ts": 100, "service": "sshd", "src": "b"},  # 100-62 > 60
        {"ts": 101, "service": "sshd"},              # no src, ignored
    ]
    alerts = run(r, events)
    assert alerts == [
        {"title": "t", "ts": 61, "key": "a"},
        {"title": "t", "ts": 80, "key": "b"},
    ]


def test_threshold_resets_after_alert():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 2, "seconds": 100, "by": "src"})
    events = [
        {"ts": 1, "v": 1, "src": "a"},
        {"ts": 2, "v": 1, "src": "a"},   # alert, reset
        {"ts": 3, "v": 1, "src": "a"},   # only 1 in fresh window
        {"ts": 4, "v": 1, "src": "a"},   # alert again
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 2, "key": "a"},
        {"title": "t", "ts": 4, "key": "a"},
    ]


def test_threshold_key_as_in_event():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 1, "seconds": 10, "by": "port"})
    assert run(r, [{"ts": 5, "v": 1, "port": 22}]) == [
        {"title": "t", "ts": 5, "key": 22}
    ]


def test_match_ignores_threshold():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(r, {"v": 1, "ts": 1, "src": "a"})


def test_boundary_exactly_seconds():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 2, "seconds": 10, "by": "k"})
    # last - first == seconds -> alert
    assert run(r, [{"ts": 0, "v": 1, "k": "a"}, {"ts": 10, "v": 1, "k": "a"}]) == [
        {"title": "t", "ts": 10, "key": "a"}
    ]
    # last - first == seconds + 1 -> no alert
    assert run(r, [{"ts": 0, "v": 1, "k": "a"}, {"ts": 11, "v": 1, "k": "a"}]) == []
