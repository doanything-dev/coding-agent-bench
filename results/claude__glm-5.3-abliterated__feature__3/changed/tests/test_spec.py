import pytest

from rules import match, run, validate, RuleError


def rule(detection, title="t", threshold=None):
    r = {"title": title, "detection": detection}
    if threshold is not None:
        r["threshold"] = threshold
    return r


def sel_rule(selection, condition="s", title="t"):
    return rule({"s": selection, "condition": condition}, title=title)


# --- Selections (items 1-6) -------------------------------------------------


def test_and_within_dict_and_or_within_list():
    r = sel_rule({"service": "sshd", "user": ["root", "admin"]})
    assert match(r, {"service": "sshd", "user": "admin"})
    assert not match(r, {"service": "sshd", "user": "bob"})
    assert not match(r, {"service": "cron", "user": "root"})


def test_list_of_dicts_or():
    r = sel_rule([{"a": 1}, {"b": 2}])
    assert match(r, {"a": 1})
    assert match(r, {"b": 2})
    assert not match(r, {"c": 3})


def test_case_insensitive_except_re():
    assert match(sel_rule({"service": "SSHD"}), {"service": "sshd"})
    assert match(sel_rule({"msg|contains": "FAILED"}), {"msg": "Login failed now"})
    assert match(sel_rule({"msg|startswith": "LOGIN"}), {"msg": "login ok"})
    assert match(sel_rule({"msg|endswith": "ERROR"}), {"msg": "disk error"})
    assert not match(sel_rule({"msg|re": "failed"}), {"msg": "FAILED"})
    assert match(sel_rule({"msg|re": "fail"}), {"msg": "prefix failed suffix"})


def test_string_comparison():
    assert match(sel_rule({"port": 22}), {"port": "22"})
    assert match(sel_rule({"port": "22"}), {"port": 22})
    assert not match(sel_rule({"port": 22}), {"port": 23})


def test_modifiers_with_list():
    r = sel_rule({"src|startswith": ["10.", "192.168."]})
    assert match(r, {"src": "10.0.0.1"})
    assert match(r, {"src": "192.168.1.2"})
    assert not match(r, {"src": "172.16.0.1"})


def test_all_modifier():
    r = sel_rule({"msg|contains|all": ["fail", "ssh"]})
    assert match(r, {"msg": "SSH login fail"})
    assert not match(r, {"msg": "login fail"})

    # `field|all` without another modifier: every listed value must match.
    r = sel_rule({"user|all": ["admin"]})
    assert match(r, {"user": "admin"})
    assert not match(r, {"user": "root"})
    r = sel_rule({"user|all": ["root", "admin"]})
    assert not match(r, {"user": "root"})
    assert match(sel_rule({"user|all": ["admin", "ADMIN"]}), {"user": "admin"})


def test_wildcards():
    r = sel_rule({"msg": "a*c"})
    assert match(r, {"msg": "ac"})
    assert match(r, {"msg": "aXYZc"})
    assert not match(r, {"msg": "ab"})
    assert not match(r, {"msg": "xac"})

    assert match(sel_rule({"msg|contains": "a*c"}), {"msg": "xxabbbczz"})
    assert match(sel_rule({"msg|startswith": "a*c"}), {"msg": "abbbc-end"})
    assert not match(sel_rule({"msg|startswith": "a*c"}), {"msg": "xabc"})
    assert match(sel_rule({"msg|endswith": "a*c"}), {"msg": "start-abbbc"})
    assert not match(sel_rule({"msg|endswith": "a*c"}), {"msg": "abc-end"})
    # Wildcard works with regex-ish characters: those are literal.
    assert match(sel_rule({"msg|contains": "a.b*c"}), {"msg": "xa.bZc"})
    assert not match(sel_rule({"msg|contains": "a.b*c"}), {"msg": "xaXbZc"})
    # `*` inside `re` is regex, not wildcard translation.
    assert match(sel_rule({"msg|re": "^a.*c$"}), {"msg": "abbbc"})


def test_none_handling():
    r = sel_rule({"user": None})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": ""})
    assert not match(r, {"user": "root"})

    empty = sel_rule({"user": ""})
    assert match(empty, {"user": ""})
    assert not match(empty, {})

    # Missing field matches nothing other than None.
    assert not match(sel_rule({"user|contains": "x"}), {})
    assert not match(sel_rule({"user|re": "x"}), {})


# --- Conditions (items 7-9) -------------------------------------------------


def test_precedence_and_parens():
    r = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "c": {"x": 3},
            "condition": "a or b and c",
        }
    )
    assert match(r, {"x": 1})
    assert not match(r, {"x": 2})
    assert not match(r, {"x": 3})
    r2 = rule(
        {
            "a": {"x": 1},
            "b": {"x": 2},
            "c": {"x": 3},
            "condition": "a or (b and c)",
        }
    )
    assert match(r2, {"x": 1})
    r3 = rule(
        {"a": {"x": 1}, "b": {"x": 2}, "c": {"x": 3}, "condition": "a and not b"}
    )
    assert match(r3, {"x": 1})
    assert not match(r3, {})
    r4 = rule({"a": {"x": 1}, "condition": "NOT a"})
    assert match(r4, {"x": 2})
    r5 = rule({"a": {"x": 1}, "b": {"x": 2}, "condition": "(a or b) and not a"})
    assert match(r5, {"x": 2})
    assert not match(r5, {"x": 1})


def test_of_them_and_patterns():
    det = {
        "sel_a": {"x": 1},
        "sel_b": {"x": 2},
        "other": {"x": 3},
        "condition": "1 of sel_*",
    }
    assert match(rule(det), {"x": 1})
    assert match(rule(det), {"x": 2})
    assert not match(rule(det), {"x": 3})

    det2 = dict(det, condition="2 of sel_*")
    assert not match(rule(det2), {"x": 1})
    det3 = {"a": {"x": 1}, "b": {"x": 2}, "condition": "2 of them"}
    assert not match(rule(det3), {"x": 1})
    det4 = {"a": {"x": 1}, "condition": "all of them"}
    assert match(rule(det4), {"x": 1})
    assert not match(rule(det4), {"x": 2})
    det5 = {"a": {"x": 1}, "b": {"x": 2}, "condition": "all of them"}
    assert not match(rule(det5), {"x": 1})
    # N larger than the number of matched selections means at least N.
    det6 = {"a": {"x": 1}, "condition": "5 of them"}
    assert not match(rule(det6), {"x": 1})


def test_of_pattern_no_match_is_error():
    det = {"a": {"x": 1}, "condition": "1 of zz_*"}
    with pytest.raises(RuleError):
        validate(rule(det))
    with pytest.raises(RuleError):
        match(rule(det), {"x": 1})
    with pytest.raises(RuleError):
        run(rule(det), [{"x": 1, "ts": 0}])


@pytest.mark.parametrize(
    "det",
    [
        {"s": {"x": 1}, "condition": "s and (s"},
        {"s": {"x": 1}, "condition": "s s"},
        {"s": {"x": 1}, "condition": ""},
        {"s": {"x": 1}, "condition": "nope"},
        {"s": {"x": 1}, "condition": "s and nope"},
        {"s": {"x|bogus": 1}, "condition": "s"},
        {"s": {"x|re": "("}, "condition": "s"},
        {"s": {"x": 1}},
        # selection name case-sensitive in conditions
        {"Sel": {"x": 1}, "condition": "sel"},
    ],
)
def test_validate_errors(det):
    with pytest.raises(RuleError):
        validate(rule(det))
    with pytest.raises(RuleError):
        match(rule(det), {"x": 1})


def test_unknown_selection_in_syntax_error():
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}, "condition": "0 of them"}))
    with pytest.raises(RuleError):
        validate(rule({"s": {"x": 1}, "condition": "1 of them or"}))


# --- Running (items 10-11) --------------------------------------------------


def test_run_without_threshold_in_order():
    r = sel_rule({"x": 1}, title="hit")
    events = [
        {"x": 1, "ts": 5},
        {"x": 2, "ts": 6},
        {"x": 1, "ts": 7},
    ]
    assert run(r, events) == [
        {"title": "hit", "ts": 5},
        {"title": "hit", "ts": 7},
    ]


def test_match_ignores_threshold():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        threshold={"count": 100, "seconds": 1, "by": "src"},
    )
    assert match(r, {"x": 1})


def test_threshold_grouping_and_window():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        title="burst",
        threshold={"count": 3, "seconds": 10, "by": "src"},
    )
    events = [
        {"x": 1, "ts": 0, "src": "a"},
        {"x": 1, "ts": 5, "src": "a"},
        {"x": 1, "ts": 10, "src": "a"},  # 10 - 0 == 10 <= 10 -> alert
        {"x": 1, "ts": 11, "src": "a"},  # new group
        {"x": 1, "ts": 12, "src": "a"},  # only 2 since reset
        {"x": 1, "ts": 13, "src": "b"},  # other group
        {"x": 1, "ts": 14},  # no src -> ignored
        {"x": 1, "ts": 15, "src": "b"},
        {"x": 1, "ts": 16, "src": "b"},
    ]
    # group "b" also reaches 3 events within 10 seconds at ts 16
    assert run(r, events) == [
        {"title": "burst", "ts": 10, "key": "a"},
        {"title": "burst", "ts": 16, "key": "b"},
    ]


def test_threshold_window_expiry():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 5, "by": "src"},
    )
    events = [
        {"x": 1, "ts": 0, "src": "a"},
        {"x": 1, "ts": 6, "src": "a"},  # 0 expired
        {"x": 1, "ts": 11, "src": "a"},  # 11 - 6 == 5 -> alert
    ]
    assert run(r, events) == [{"title": "t", "ts": 11, "key": "a"}]


def test_threshold_key_type_preserved():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 5, "by": "port"},
    )
    events = [
        {"x": 1, "ts": 1, "port": 22},
        {"x": 1, "ts": 2, "port": 22},
    ]
    assert run(r, events) == [{"title": "t", "ts": 2, "key": 22}]


def test_threshold_none_key_counts_as_missing():
    r = rule(
        {"s": {"x": 1}, "condition": "s"},
        threshold={"count": 2, "seconds": 5, "by": "src"},
    )
    events = [
        {"x": 1, "ts": 1},
        {"x": 1, "ts": 2},
    ]
    assert run(r, events) == []


def test_operators_case_insensitive():
    r = rule(
        {"a": {"x": 1}, "b": {"x": 2}, "condition": "NOT b AND (a OR b)"}
    )
    assert match(r, {"x": 1})
    assert not match(r, {"x": 2})
    r2 = rule({"a": {"x": 1}, "condition": "All OF Them"})
    assert match(r2, {"x": 1})


def test_selection_names_with_punctuation():
    r = rule(
        {"sel-1.a": {"x": 1}, "sel-2": {"x": 2}, "condition": "1 of sel-*"}
    )
    assert match(r, {"x": 1})
    assert match(r, {"x": 2})


def test_them_with_no_selections_is_error():
    with pytest.raises(RuleError):
        validate(rule({"condition": "1 of them"}))


def test_validate_returns_none_for_valid_rule():
    assert validate(sel_rule({"x": 1})) is None
