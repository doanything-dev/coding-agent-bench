import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


SSH = {
    "fail": {"service": "sshd", "msg|contains": "Failed password"},
    "internal": {"src|startswith": ["10.", "192.168."]},
    "condition": "fail and not internal",
}


def test_spec_example():
    r = rule(SSH)
    assert match(r, {"service": "sshd", "msg": "Failed password for root", "src": "8.8.8.8"})
    assert not match(r, {"service": "sshd", "msg": "Failed password for root", "src": "10.0.0.1"})
    assert not match(r, {"service": "cron", "msg": "Failed password for root", "src": "8.8.8.8"})


# 7. operators, precedence, parentheses, case-insensitivity
@pytest.mark.parametrize(
    "condition,event,expected",
    [
        ("a and b", {"a": 1, "b": 1}, True),
        ("a and b", {"a": 1}, False),
        ("a or b", {"b": 1}, True),
        ("a or b", {}, False),
        ("not a", {}, True),
        ("not a", {"a": 1}, False),
        ("not not a", {"a": 1}, True),
        # not binds tighter than and
        ("not a and b", {"b": 1}, True),
        ("not (a and b)", {"a": 1}, True),
        ("not (a and b)", {"a": 1, "b": 1}, False),
        # and binds tighter than or
        ("a or b and c", {"a": 1}, True),
        ("a or b and c", {"b": 1}, False),
        ("a or b and c", {"b": 1, "c": 1}, True),
        ("(a or b) and c", {"a": 1}, False),
        ("(a or b) and c", {"a": 1, "c": 1}, True),
        # operators are case-insensitive
        ("a AND b", {"a": 1, "b": 1}, True),
        ("a OR b", {"b": 1}, True),
        ("NOT a", {}, True),
        ("Not a and b or c", {"b": 1}, True),
        # whitespace
        ("  a   and   b ", {"a": 1, "b": 1}, True),
    ],
)
def test_operators(condition, event, expected):
    r = rule({"a": {"a": 1}, "b": {"b": 1}, "c": {"c": 1}, "condition": condition})
    assert match(r, event) is expected


def test_selection_names_are_case_sensitive():
    r = rule({"sel": {"a": 1}, "condition": "SEL"})
    with pytest.raises(RuleError):
        match(r, {"a": 1})


def test_of():
    detection = {
        "sel_a": {"a": 1},
        "sel_b": {"b": 1},
        "other": {"c": 1},
        "condition": "condition",
    }
    both = {"a": 1, "b": 1}

    detection["condition"] = "1 of them"
    assert match(rule(detection), both)
    detection["condition"] = "1 of sel_*"
    assert match(rule(detection), both)
    detection["condition"] = "1 of x_*"
    with pytest.raises(RuleError):
        match(rule(detection), both)
    detection["condition"] = "2 of sel_*"
    assert match(rule(detection), both)
    assert not match(rule(detection), {"a": 1})
    detection["condition"] = "3 of them"
    assert not match(rule(detection), both)
    assert match(rule(detection), {"a": 1, "b": 1, "c": 1})
    detection["condition"] = "all of them"
    assert not match(rule(detection), both)
    assert match(rule(detection), {"a": 1, "b": 1, "c": 1})
    detection["condition"] = "all of sel_*"
    assert match(rule(detection), both)
    assert not match(rule(detection), {"a": 1})
    detection["condition"] = "all of sel_* and not other"
    assert match(rule(detection), both)
    assert not match(rule(detection), {"a": 1, "b": 1, "c": 1})
    detection["condition"] = "1 of sel_* or other"
    assert match(rule(detection), {"c": 1})
    assert not match(rule(detection), {})
    detection["condition"] = "not 1 of sel_*"
    assert not match(rule(detection), both)
    assert match(rule(detection), {})
    detection["condition"] = "2 of them and not 3 of them"
    assert match(rule(detection), both)


def test_of_with_prefix_matching_several():
    detection = {"sel_a": {"a": 1}, "sel_b": {"b": 1}, "other": {"c": 1}, "condition": "2 of sel_*"}
    assert match(rule(detection), {"a": 1, "b": 1})
    assert not match(rule(detection), {"a": 1, "c": 1})
    detection["condition"] = "2 of *"
    assert match(rule(detection), {"a": 1, "c": 1})


def test_of_pattern_matching_nothing_is_error():
    r = rule({"sel": {"a": 1}, "condition": "1 of missing_*"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"a": 1})
    with pytest.raises(RuleError):
        run(r, [{"a": 1, "ts": 1}])


def test_of_inside_parentheses():
    detection = {"sel_a": {"a": 1}, "other": {"b": 1}, "condition": "(1 of sel_*) and not other"}
    assert match(rule(detection), {"a": 1})
    assert not match(rule(detection), {"a": 1, "b": 1})
    detection["condition"] = "not (all of them)"
    assert match(rule(detection), {"a": 1})
    assert not match(rule(detection), {"a": 1, "b": 1})


def test_selection_list_with_modifiers():
    detection = {
        "sel": [
            {"service": "sshd", "msg|contains": "Failed password"},
            {"service|re": r"^sudo$", "user|endswith|all": ["root", "*ot"]},
        ],
        "condition": "sel",
    }
    r = rule(detection)
    assert match(r, {"service": "sshd", "msg": "Failed password for root"})
    assert match(r, {"service": "sudo", "user": "root"})
    assert not match(r, {"service": "sudo", "user": "admin"})
    assert not match(r, {"service": "sudo"})


# 9. validation errors
@pytest.mark.parametrize(
    "detection",
    [
        {"sel": {"a": 1}},  # missing condition
        {"condition": "sel and"},  # syntax error
        {"condition": "and sel"},
        {"condition": "sel and"},
        {"condition": "(sel"},
        {"condition": "sel)"},
        {"condition": ""},
        {"condition": "1 of"},
        {"condition": "1 sel"},
        {"condition": "0 of sel_*"},
        {"condition": "1 of sel"},
        {"condition": None},
    ],
)
def test_syntax_errors(detection):
    r = rule(detection)
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {})
    with pytest.raises(RuleError):
        run(r, [])


def test_unknown_selection_name():
    r = rule({"sel": {"a": 1}, "condition": "sel and nope"})
    with pytest.raises(RuleError):
        validate(r)


def test_unknown_modifier_is_error_even_if_unused():
    r = rule({"sel": {"a": 1}, "other": {"a|nope": 1}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"a": 1})


def test_invalid_regex_is_error_even_if_unused():
    r = rule({"sel": {"a": 1}, "other": {"a|re": "("}, "condition": "sel"})
    with pytest.raises(RuleError):
        validate(r)


def test_valid_rule_does_not_raise():
    validate(rule(SSH))


# 10. match ignores threshold
def test_match_ignores_threshold():
    r = rule(SSH, threshold={"count": 5, "seconds": 60, "by": "src"})
    assert match(r, {"service": "sshd", "msg": "Failed password for root", "src": "8.8.8.8"})
    assert run(r, [{"service": "sshd", "msg": "Failed password for root", "src": "8.8.8.8", "ts": 1}]) == []
