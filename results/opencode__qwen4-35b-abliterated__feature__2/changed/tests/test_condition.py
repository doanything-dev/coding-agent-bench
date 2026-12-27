import pytest

from rules import RuleError, match, validate


def make_rule(condition):
    return {
        "title": "t",
        "detection": {
            "fail": {"service": "sshd", "msg|contains": "Failed password"},
            "internal": {"src|startswith": ["10.", "192.168."]},
            "sel_a": {"x": "1"},
            "sel_b": {"x": "2"},
            "sel_c": {"x": "3"},
            "condition": condition,
        },
    }


def ev(**event):
    event.setdefault("service", "sshd")
    event.setdefault("msg", "Failed password")
    event.setdefault("src", "1.2.3.4")
    return event


def test_simple_selection():
    rule = make_rule("fail")
    assert match(rule, ev())
    assert not match(rule, ev(service="cron"))


def test_and_not():
    rule = make_rule("fail and not internal")
    assert match(rule, ev())  # external sshd failure
    assert not match(rule, ev(src="10.0.0.1"))  # internal
    assert not match(rule, ev(service="cron"))


def test_or():
    rule = make_rule("fail or internal")
    assert match(rule, ev())
    assert match(rule, ev(service="cron", src="10.0.0.1"))
    assert not match(rule, ev(service="cron", src="1.2.3.4"))


def test_precedence_not_tighter_than_and():
    # "not a and b" == "(not a) and b"
    rule = make_rule("not fail and sel_a")
    assert match(rule, ev(x="1", service="cron", msg="ok"))  # not fail, sel_a
    assert not match(rule, ev(x="1"))  # fail true -> not fail false
    # ... while "a and not b" also works
    rule2 = make_rule("sel_a and not fail")
    assert not match(rule2, ev(x="1"))
    assert match(rule2, ev(x="1", msg="ok"))


def test_precedence_and_tighter_than_or():
    # "a or b and c" == "a or (b and c)"
    rule = make_rule("sel_b or sel_a and sel_c")
    # sel_a false, sel_c false, sel_b false -> false
    assert not match(rule, ev(x="1"))
    assert match(rule, ev(x="2"))
    # if a and c were both true it would match too; here only b matters


def test_parentheses():
    rule = make_rule("(sel_b or sel_a) and not fail")
    assert match(rule, ev(x="2", msg="ok"))
    assert not match(rule, ev(x="2"))
    assert not match(rule, ev(x="1"))  # sel_a true but fail also true


def test_operators_case_insensitive():
    rule = make_rule("fail AND NOT internal")
    assert match(rule, ev())
    assert not match(rule, ev(src="10.0.0.1"))
    # selection names are case-sensitive
    rule2 = make_rule("Fail")
    with pytest.raises(RuleError):
        match(rule2, ev())


def test_one_of_them():
    rule = make_rule("1 of them")
    assert match(rule, ev())
    rule2 = make_rule("1 of THEM")
    assert match(rule2, ev())


def test_all_of_them():
    # every selection must match
    small = {
        "title": "t",
        "detection": {
            "s1": {"a": "1"},
            "s2": {"a": "1"},
            "condition": "all of them",
        },
    }
    assert match(small, {"a": "1"})
    assert not match(small, {"a": "2"})
    # with the big rule, sel_a/sel_b/sel_c require different x values, so
    # "all of them" can never match
    assert not match(make_rule("all of them"), ev())


def test_n_of_pattern():
    # sel_a, sel_b, sel_c test x against 1, 2, 3; an event matches at most one
    assert match(make_rule("1 of sel_*"), ev(x="1"))
    assert not match(make_rule("2 of sel_*"), ev(x="1"))
    assert not match(make_rule("3 of sel_*"), ev(x="1"))
    assert match(make_rule("1 of sel_a*"), ev(x="1"))
    with pytest.raises(RuleError):
        validate(make_rule("1 of sel_z*"))  # pattern matches no selection


def test_all_of_pattern():
    rule = make_rule("all of sel_*")
    assert not match(rule, ev(x="1"))  # sel_b and sel_c do not match
    # construct an event where all three match is impossible (x differs),
    # so use a pattern that can fully match
    small = {
        "title": "t",
        "detection": {
            "s1": {"a": "1"},
            "s2": {"a": "1"},
            "condition": "all of s*",
        },
    }
    assert match(small, {"a": "1"})
    assert not match(small, {"a": "2"})


def test_pattern_matches_no_selection_is_error():
    with pytest.raises(RuleError):
        match(make_rule("1 of nonexistent_*"), ev())
    with pytest.raises(RuleError):
        match(make_rule("1 of nothere"), ev())


def test_unknown_selection_is_error():
    with pytest.raises(RuleError):
        match(make_rule("nope"), ev())


def test_syntax_errors():
    for cond in [
        "",
        "   ",
        "fail and",
        "and fail",
        "not",
        "(fail",
        "fail)",
        "()",
        "fail or or",
        "1 of",
        "1 of sel",  # bare name is not a valid pattern
        "of them",
        "all",  # "all" alone is a selection name lookup; here unknown
    ]:
        with pytest.raises(RuleError):
            match(make_rule(cond), ev())


def test_all_as_selection_name():
    # "all" not followed by "of" is treated as a selection name
    rule = {
        "title": "t",
        "detection": {"all": {"x": "1"}, "condition": "all"},
    }
    assert match(rule, {"x": "1"})
    assert not match(rule, {"x": "2"})


def test_not_of():
    rule = make_rule("not (fail or internal)")
    assert match(rule, ev(service="cron", src="8.8.8.8"))
    assert not match(rule, ev())


def test_nested_not():
    rule = make_rule("not not fail")
    assert match(rule, ev())
    assert not match(rule, ev(service="cron"))
