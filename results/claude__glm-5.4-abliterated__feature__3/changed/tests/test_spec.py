import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    return {"title": "t", "detection": detection, **extra}


# --- Selections -------------------------------------------------------------

def test_all_keys_and_any_value_in_list():
    r = rule({"sel": {"service": "sshd", "msg|contains": ["Failed password", "Invalid user"]}, "condition": "sel"})
    assert match(r, {"service": "sshd", "msg": "Failed password for root"})
    assert match(r, {"service": "sshd", "msg": "Invalid user bob"})
    assert not match(r, {"service": "sudo", "msg": "Failed password"})
    assert not match(r, {"service": "sshd", "msg": "Accepted password"})


def test_list_of_selections_is_or():
    r = rule({"sel": [{"a": 1, "b": 2}, {"a": 3}], "condition": "sel"})
    assert match(r, {"a": 1, "b": 2})
    assert match(r, {"a": 3})
    assert not match(r, {"a": 1, "b": 9})
    assert not match(r, {"a": 2})


def test_modifiers():
    r = rule({"sel": {"cmd|startswith": "curl", "host|endswith": ".example.com", "path|re": r"/admin/\d+"}, "condition": "sel"})
    assert match(r, {"cmd": "curl http://x", "host": "a.example.com", "path": "/admin/12"})
    assert not match(r, {"cmd": "nc", "host": "a.example.com", "path": "/admin/12"})
    assert not match(r, {"cmd": "curl http://x", "host": "a.example.com.evil", "path": "/admin/12"})
    assert not match(r, {"cmd": "curl http://x", "host": "a.example.com", "path": "/admin/"})


def test_all_modifier_requires_every_value():
    r = rule({"sel": {"cmd|contains|all": ["powershell", "-enc"]}, "condition": "sel"})
    assert match(r, {"cmd": "powershell -enc AAA"})
    assert not match(r, {"cmd": "powershell -file x"})
    assert not match(r, {"cmd": "-enc AAA"})


def test_field_all_without_other_modifier_is_valid():
    r = rule({"sel": {"user|all": ["alice", "bob"]}, "condition": "sel"})
    assert not match(r, {"user": "alice"})
    assert not match(r, {"user": ["alice", "bob"]})  # values compared as strings
    r2 = rule({"sel": {"user|all": "alice"}, "condition": "sel"})
    assert match(r2, {"user": "alice"})


def test_case_insensitive_except_re():
    r = rule({"sel": {"service": "SSHd"}, "condition": "sel"})
    assert match(r, {"service": "sshd"})
    r = rule({"sel": {"msg|contains": "failed"}, "condition": "sel"})
    assert match(r, {"msg": "FAILED password"})
    r = rule({"sel": {"msg|startswith": "failed"}, "condition": "sel"})
    assert match(r, {"msg": "Failed password"})
    r = rule({"sel": {"msg|endswith": "user"}, "condition": "sel"})
    assert match(r, {"msg": "Invalid USER"})
    r = rule({"sel": {"msg|re": "failed"}, "condition": "sel"})
    assert match(r, {"msg": "a failed b"})  # search, not anchored
    assert not match(r, {"msg": "FAILED"})


def test_values_compared_as_strings():
    r = rule({"sel": {"port": "22", "uid": 0}, "condition": "sel"})
    assert match(r, {"port": 22, "uid": "0"})
    assert not match(r, {"port": 22, "uid": "00"})


def test_wildcard():
    r = rule({"sel": {"user": "svc-*"}, "condition": "sel"})
    assert match(r, {"user": "svc-web"})
    assert match(r, {"user": "svc-"})
    assert not match(r, {"user": "svc"})
    assert not match(r, {"user": "xsvc-web"})
    r = rule({"sel": {"user": "*svc*"}, "condition": "sel"})
    assert match(r, {"user": "svc"})
    assert match(r, {"user": "asvcb"})
    # `*` also spans characters under the modifiers, so `startswith "*svc"`
    # accepts anything before "svc" and `endswith "svc*"` anything after it.
    r = rule({"sel": {"user|startswith": "*svc"}, "condition": "sel"})
    assert match(r, {"user": "xsvc"})
    assert match(r, {"user": "svcX"})
    assert not match(r, {"user": "xsvx"})
    r = rule({"sel": {"user|endswith": "svc*"}, "condition": "sel"})
    assert match(r, {"user": "xsvc"})
    assert match(r, {"user": "svcX"})
    assert not match(r, {"user": "xsvc".replace("svc", "svx")})
    assert not match(r, {"user": "abc"})
    r = rule({"sel": {"user|contains": "a*b"}, "condition": "sel"})
    assert match(r, {"user": "xxabyy"})
    assert match(r, {"user": "xabyb"})
    assert not match(r, {"user": "xxbayy"})
    # No escape: other characters are literal, and `*` is not a regex.
    r = rule({"sel": {"cmd|contains": "a.b*c"}, "condition": "sel"})
    assert match(r, {"cmd": "xa.bybc"})
    assert not match(r, {"cmd": "xazbyc"})
    r = rule({"sel": {"cmd": ".*"}, "condition": "sel"})
    assert match(r, {"cmd": ".*"})
    assert not match(r, {"cmd": "aaa"})


def test_newline_is_matched_by_star_and_contains():
    r = rule({"sel": {"msg|contains": "a*b"}, "condition": "sel"})
    assert match(r, {"msg": "a\nb"})
    r = rule({"sel": {"msg": "a*b"}, "condition": "sel"})
    assert match(r, {"msg": "a\nb"})


def test_none_and_missing():
    r = rule({"sel": {"user": None}, "condition": "sel"})
    assert match(r, {"user": None})
    assert not match(r, {"user": "alice"})
    assert match(r, {"service": "x"})
    r = rule({"sel": {"user": ""}, "condition": "sel"})
    assert match(r, {"user": ""})
    assert not match(r, {"service": "x"})
    assert not match(r, {"user": None})
    r = rule({"sel": {"user": [None, "alice"]}, "condition": "sel"})
    assert match(r, {})
    assert match(r, {"user": "alice"})
    assert not match(r, {"user": "bob"})
    r = rule({"sel": {"user|contains": "a"}, "condition": "sel"})
    assert not match(r, {})
    assert not match(r, {"user": None})
    r = rule({"sel": {"user|startswith": "*"}, "condition": "sel"})
    assert match(r, {"user": ""})
    assert not match(r, {})
    assert not match(r, {"user": None})


# --- Conditions -----------------------------------------------------------

@pytest.mark.parametrize("condition, expected", [
    ("a and not b", {"a": 1}),
    ("a or b", {"a": 1}),
    ("a or b", {"b": 1}),
    ("(a or b) and c", {"b": 1, "c": 1}),
    ("not a and b or c", {"c": 1}),
    ("not a and b or c", {"b": 1}),
    ("not (a and b) OR c", {"a": 1, "c": 1}),
    ("NOT a AND not b", {}),
    ("not a or b and c", {"b": 1, "c": 1}),
    ("not a or b and c", {"b": 1}),
    ("not a or b and c", {}),
    # Parentheses bind the `not` to the whole group, so a lone `c` satisfies the rule.
    ("not (a and b) or c", {"c": 1}),
    ("not (a and b)", {"a": 1}),
    ("not a and b or c", {"b": 1}),
])
def test_condition_matches(condition, expected):
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1}, "condition": condition})
    assert match(r, expected)


@pytest.mark.parametrize("condition, event", [
    ("a and not b", {"a": 1, "b": 1}),
    ("(a or b) and c", {"b": 1}),
    ("not a and b or c", {"a": 1, "b": 1}),
    # `and` binds tighter than `or`: this is `not a or (b and c)`, not `not (a or b)`.
    ("not a or b and c", {"a": 1}),
    # `not` binds tighter than `and`: this is `(not a) and b`, not `not (a and b)`.
    ("not a and b", {"a": 1, "b": 1}),
    # Parentheses override: this is `not (a and b)`, which holds when `a` is absent.
    ("not (a and b)", {"a": 1, "b": 1}),
])
def test_condition_does_not_match(condition, event):
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1}, "condition": condition})
    assert not match(r, event)


def test_not_binds_tighter_than_and():
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "condition": "not a and b"})
    assert not match(r, {"a": 1, "b": 1})
    assert match(r, {"b": 1})


def test_n_of_patterns():
    r = rule({"sel_a": {"a": 1}, "sel_b": {"b": 1}, "sel_c": {"c": 1}, "other": {"o": 1},
              "condition": "2 of sel_*"})
    assert not match(r, {"a": 1, "o": 1})
    assert match(r, {"a": 1, "b": 1})
    assert match(r, {"a": 1, "b": 1, "c": 1})
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "condition": "1 of them"})
    assert match(r, {"a": 1})
    assert not match(r, {})
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "condition": "all of them"})
    assert match(r, {"a": 1, "b": 1})
    assert not match(r, {"a": 1})
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "condition": "not 1 of them"})
    assert not match(r, {"b": 1})
    assert match(r, {})
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1},
              "condition": "3 of them and not other", "other": {"o": 1}})
    assert match(r, {"a": 1, "b": 1, "c": 1})
    assert not match(r, {"a": 1, "b": 1, "c": 1, "o": 1})


def test_selection_names_are_case_sensitive():
    r = rule({"Sel": {"a": 1}, "condition": "sel"})
    with pytest.raises(RuleError):
        match(r, {"a": 1})
    r = rule({"Sel": {"a": 1}, "condition": "Sel"})
    assert match(r, {"a": 1})


# --- Validation -----------------------------------------------------------

BAD_RULES = {
    "unknown modifier": {"sel": {"a|contians": "x"}, "condition": "sel"},
    "invalid regex": {"sel": {"a|re": "("}, "condition": "sel"},
    "missing condition": {"sel": {"a": 1}},
    "syntax error 1": {"sel": {"a": 1}, "condition": "sel and"},
    "syntax error 2": {"sel": {"a": 1}, "condition": "and sel"},
    "syntax error 3": {"sel": {"a": 1}, "condition": "(sel"},
    "syntax error 4": {"sel": {"a": 1}, "condition": "sel)"},
    "syntax error 5": {"sel": {"a": 1}, "condition": "1 of"},
    "syntax error 6": {"sel": {"a": 1}, "condition": "1 sel"},
    "syntax error 7": {"sel": {"a": 1}, "condition": "sel sel"},
    "syntax error 8": {"sel": {"a": 1}, "condition": ""},
    "unknown selection": {"sel": {"a": 1}, "condition": "missing"},
    "unknown pattern": {"sel": {"a": 1}, "condition": "1 of other_*"},
    "empty them": {"condition": "1 of them"},
}


@pytest.mark.parametrize("detection", BAD_RULES.values(), ids=BAD_RULES.keys())
def test_invalid_rules(detection):
    r = rule(detection)
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"a": 1})
    with pytest.raises(RuleError):
        run(r, [{"a": 1, "ts": 1}])


def test_valid_rules_validate_cleanly():
    validate(rule({"a": {"a": 1, "b|re|all": ["x", "y"], "c|all": None}, "condition": "not a"}))
    validate(rule({"a": [{"x": 1}], "condition": "1 of them"}))


# --- Running --------------------------------------------------------------

def test_run_without_threshold_is_in_order():
    r = rule({"sel": {"a": 1}, "condition": "sel"})
    events = [{"ts": 3, "a": 1}, {"ts": 1, "a": 0}, {"ts": 2, "a": 1}]
    assert run(r, events) == [{"title": "t", "ts": 3}, {"title": "t", "ts": 2}]


def test_run_match_ignores_threshold():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(r, {"a": 1})
    assert run(r, [{"ts": 1, "a": 1, "src": "x"}]) == []


def test_threshold_groups_by_field_and_resets():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"ts": 0, "a": 1, "src": "A"},
        {"ts": 10, "a": 1, "src": "B"},
        {"ts": 20, "a": 1, "src": "A"},
        {"ts": 30, "a": 1, "src": "A"},     # A completes at 30
        {"ts": 40, "a": 1, "src": "A"},
        {"ts": 50, "a": 1, "src": "B"},
        {"ts": 71, "a": 1, "src": "B"},     # 10, 50, 71: 71-10 > 60, so 10 drops out
        {"ts": 100, "a": 1, "src": "B"},    # B: 50, 71, 100 completes at 100
        {"ts": 120, "a": 1, "src": "B"},
        {"ts": 130, "a": 1, "src": "A"},
        {"ts": 140, "a": 1, "src": "A"},    # A: 130, 140 is only two since the reset
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 30, "key": "A"},
        {"title": "t", "ts": 100, "key": "B"},
    ]


def test_threshold_boundary_is_inclusive():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 2, "seconds": 60, "by": "src"})
    assert run(r, [{"ts": 0, "a": 1, "src": "x"}, {"ts": 60, "a": 1, "src": "x"}]) == [
        {"title": "t", "ts": 60, "key": "x"}]
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 2, "seconds": 59, "by": "src"})
    assert run(r, [{"ts": 0, "a": 1, "src": "x"}, {"ts": 60, "a": 1, "src": "x"}]) == []
    # 0, 60, 100 span 100 seconds, so they are not three within 59. The event at
    # 0 drops out of the window and 60, 100, 118 (a span of 58) complete the count.
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 3, "seconds": 59, "by": "src"})
    events = [{"ts": ts, "a": 1, "src": "x"} for ts in (0, 60, 100, 118)]
    assert run(r, events) == [{"title": "t", "ts": 118, "key": "x"}]


def test_threshold_ignores_non_matching_and_fieldless_events():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 0, "a": 1},
        {"ts": 1, "a": 0, "src": "x"},
        {"ts": 2, "a": 1, "src": "x"},
        {"ts": 3, "a": 1},
        {"ts": 4, "a": 1, "src": "x"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 4, "key": "x"}]


def test_threshold_key_is_the_event_value():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 1, "seconds": 60, "by": "uid"})
    alerts = run(r, [{"ts": 0, "a": 1, "uid": 10}, {"ts": 1, "a": 1, "uid": "10"}])
    assert [a["key"] for a in alerts] == [10, "10"]
    assert isinstance(alerts[0]["key"], int)


def test_threshold_with_tied_timestamps():
    r = rule({"sel": {"a": 1}, "condition": "sel"}, threshold={"count": 3, "seconds": 0, "by": "src"})
    events = [{"ts": 5, "a": 1, "src": "x"}] * 4
    assert run(r, events) == [{"title": "t", "ts": 5, "key": "x"}]


def test_readme_example():
    r = {
        "title": "SSH brute force",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "condition": "fail and not internal",
        },
        "threshold": {"count": 5, "seconds": 60, "by": "src"},
    }
    events = [{"ts": t, "service": "sshd", "msg": f"Failed password for user {t}", "src": "203.0.113.5"}
              for t in range(0, 100, 10)]
    internal = [{"ts": t, "service": "sshd", "msg": "Failed password", "src": "10.0.0.1"} for t in range(0, 100, 10)]
    # Five events ten seconds apart fire at 40; the group then starts again from zero.
    assert run(r, events) == [{"title": "SSH brute force", "ts": 40, "key": "203.0.113.5"},
                              {"title": "SSH brute force", "ts": 90, "key": "203.0.113.5"}]
    assert run(r, internal) == []
