import pytest

from rules import RuleError, match


def rule(detection):
    return {"title": "t", "detection": detection}


E = {"service": "sshd", "src": "10.0.0.1", "msg": "Failed password"}


def test_single_selection():
    r = rule({"sel": {"service": "sshd"}, "condition": "sel"})
    assert match(r, E)


def test_and_or_not():
    d = {
        "fail": {"msg|contains": "Failed"},
        "internal": {"src|startswith": "10."},
        "condition": "fail and not internal",
    }
    assert not match(rule(d), E)  # E is internal (10.*), so 'not internal' fails
    external = {"service": "sshd", "src": "1.2.3.4", "msg": "Failed password"}
    assert match(rule(d), external)


def test_precedence_not_and_or():
    # a and b or c  =>  (a and b) or c
    d = {
        "a": {"service": "sshd"},
        "b": {"msg|contains": "Failed"},
        "c": {"msg|contains": "Accepted"},
        "condition": "a and b or c",
    }
    r = rule(d)
    assert match(r, E)                       # a and b true
    assert match(r, {"msg": "Accepted"})     # c true
    assert not match(r, {"service": "sshd", "msg": "ok"})  # none true

    # not binds tightest: not a and b == (not a) and b
    d2 = {"a": {"service": "sshd"}, "b": {"msg|contains": "Failed"},
          "condition": "not a and b"}
    assert match(rule(d2), {"service": "cron", "msg": "Failed"})
    assert not match(rule(d2), E)  # a true => not a false


def test_parentheses():
    d = {
        "a": {"service": "sshd"},
        "b": {"msg|contains": "Failed"},
        "c": {"msg|contains": "Accepted"},
        "condition": "(a or b) and not c",
    }
    assert match(rule(d), E)
    assert not match(rule(d), {"service": "cron", "msg": "Accepted"})


def test_operators_case_insensitive():
    # Operators are case-insensitive; selection names are case-sensitive.
    d = {"sel": {"service": "sshd"}, "other": {"msg": "x"},
         "condition": "sel AND NOT other"}
    assert match(rule(d), E)  # 'other' doesn't match E, so NOT other is true
    d2 = {"sel": {"service": "sshd"}, "other": {"msg|contains": "Failed"},
          "condition": "sel AND NOT other"}
    assert not match(rule(d2), E)  # both match E -> NOT other is False
    with pytest.raises(RuleError):
        match(rule({"sel": {"service": "sshd"}, "condition": "SEL"}), E)


def test_names_case_sensitive():
    d = {"Sel": {"service": "sshd"}, "condition": "sel"}
    with pytest.raises(RuleError):
        match(rule(d), E)


def test_one_of():
    d = {
        "sel_a": {"service": "sshd"},
        "sel_b": {"msg|contains": "Accepted"},
        "sel_c": {"src": "1.2.3.4"},
        "condition": "1 of sel_*",
    }
    assert match(rule(d), E)           # sel_a matches -> 1 hit
    d2 = dict(d, condition="2 of sel_*")
    assert not match(rule(d2), E)      # only 1 hit


def test_two_of():
    d = {
        "sel_a": {"service": "sshd"},
        "sel_b": {"msg|contains": "Failed"},
        "sel_c": {"src": "1.2.3.4"},
        "condition": "2 of sel_*",
    }
    assert match(rule(d), E)


def test_all_of():
    d = {
        "sel_a": {"service": "sshd"},
        "sel_b": {"msg|contains": "Failed"},
        "sel_c": {"src": "1.2.3.4"},
        "condition": "all of sel_*",
    }
    assert not match(rule(d), E)  # sel_c doesn't match
    d2 = {"sel_a": {"service": "sshd"}, "sel_b": {"msg|contains": "Failed"},
          "condition": "all of sel_*"}
    assert match(rule(d2), E)


def test_them():
    d = {
        "sel_a": {"service": "sshd"},
        "sel_b": {"msg|contains": "Failed"},
        "condition": "all of them",
    }
    assert match(rule(d), E)
    d2 = dict(d, condition="1 of them")
    assert match(rule(d2), E)


def test_pattern_no_matches():
    d = {"sel_a": {"service": "sshd"}, "condition": "1 of sel_*"}
    assert match(rule(d), E)
    d2 = {"sel_a": {"service": "sshd"}, "condition": "1 of nonexistent_*"}
    with pytest.raises(RuleError):
        match(rule(d2), E)


def test_syntax_errors():
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": ""}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "a and"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "(a"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "a)"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "a b"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "1 of"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "0 of them"}), E)
    with pytest.raises(RuleError):
        match(rule({"a": {"service": "sshd"}, "condition": "all"}), E)


def test_validate():
    from rules import validate
    validate(rule({"a": {"service": "sshd"}, "condition": "a"}))
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"service": "sshd"}}})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"bad|key": "x"},
                                              "condition": "a"}})