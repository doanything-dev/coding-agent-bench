import pytest

from rules import RuleError, match


def rule(sel, condition="sel"):
    return {"title": "t", "detection": {"sel": sel, "condition": condition}}


# --- item 1: keys AND together, list values are OR, |all requires every ---

def test_multiple_keys_and():
    r = rule({"service": "sshd", "user": "root"})
    assert match(r, {"service": "sshd", "user": "root"})
    assert not match(r, {"service": "sshd", "user": "bob"})


def test_list_is_or():
    r = rule({"service": ["sshd", "cron"]})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "atd"})


def test_all_requires_every_value():
    r = rule({"msg|contains|all": ["failed", "root"]})
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "Failed password for bob"})
    assert not match(r, {"msg": "login for root"})


def test_all_on_plain_field():
    r = rule({"service|all": ["sshd", "SSHD"]})
    assert match(r, {"service": "sshd"})  # both equal after case folding


# --- item 2: selection as list of dicts ---

def test_selection_list_is_or():
    r = rule([{"service": "sshd"}, {"user": "root"}])
    assert match(r, {"service": "sshd"})
    assert match(r, {"user": "root"})
    assert not match(r, {"service": "cron", "user": "bob"})


# --- item 3: modifiers ---

def test_contains():
    r = rule({"msg|contains": "Failed password"})
    assert match(r, {"msg": "ssh: Failed password for root"})
    assert not match(r, {"msg": "Accepted password"})


def test_startswith_endswith():
    assert match(rule({"msg|startswith": "Failed"}), {"msg": "Failed password"})
    assert not match(rule({"msg|startswith": "ailed"}), {"msg": "Failed password"})
    assert match(rule({"msg|endswith": "word"}), {"msg": "Failed password"})
    assert not match(rule({"msg|endswith": "Fail"}), {"msg": "Failed password"})


def test_re_is_search_case_sensitive():
    r = rule({"msg|re": "f[a-z]il"})
    assert match(r, {"msg": "Failed"}) is False
    assert match(r, {"msg": "login failed"})
    assert not match(r, {"msg": "nothing"})


def test_unknown_modifier():
    with pytest.raises(RuleError):
        match(rule({"msg|regex": "x"}), {})


def test_bare_all_is_valid():
    r = rule({"service|all": "sshd"})
    assert match(r, {"service": "sshd"})


# --- item 4: case-insensitive, string comparison ---

def test_case_insensitive():
    r = rule({"service": "SSHD"})
    assert match(r, {"service": "sshd"})


def test_int_matches_str():
    r = rule({"port": 22})
    assert match(r, {"port": "22"})
    assert match(rule({"port": "22"}), {"port": 22})


def test_re_case_sensitive():
    assert not match(rule({"msg|re": "SSH"}), {"msg": "ssh here"})
    assert match(rule({"msg|re": "SSH"}), {"msg": "uses SSH here"})


# --- item 5: wildcards ---

def test_wildcard():
    r = rule({"service": "ssh*"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "ssh"})
    assert not match(r, {"service": "cron"})


def test_wildcard_matches_nothing_too():
    assert match(rule({"service": "*"}), {"service": "anything"})
    assert match(rule({"msg|startswith": "*pass"}), {"msg": "password"})
    assert match(rule({"msg|endswith": "word*"}), {"msg": "a word"})
    assert match(rule({"msg|contains": "a*bc"}), {"msg": "axxbc here"})


def test_wildcard_chars_are_literal():
    assert not match(rule({"msg": "a.c"}), {"msg": "abc"})
    # inside re values, regex syntax is regex syntax: a+b means one-or-more a
    assert match(rule({"msg|re": "a+b"}), {"msg": "aaab"})
    assert not match(rule({"msg|re": "a+b"}), {"msg": "x a+b y"})


# --- item 6: None ---

def test_none_matches_missing_or_none():
    r = rule({"user": None})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": ""})
    assert not match(r, {"user": "root"})


def test_missing_field_matches_nothing_else():
    assert not match(rule({"user": "root"}), {})
    assert not match(rule({"user": ""}), {})
    assert not match(rule({"user|contains": "roo"}), {})
    assert not match(rule({"user": "*"}), {})


def test_none_in_list():
    assert match(rule({"user": [None, "root"]}), {})
    assert not match(rule({"user|all": [None, "root"]}), {})


# --- items 7-8: conditions ---

def test_condition_precedence():
    d = {
        "a": {"x": "1"},
        "b": {"y": "2"},
        "c": {"z": "3"},
    }
    # 'or' binds looser than 'and'
    r = {"title": "t", "detection": dict(d, condition="a or b and c")}
    assert match(r, {"x": "1"})
    assert not match(r, {"y": "2"})
    assert match(r, {"y": "2", "z": "3"})
    # 'not' binds tightest
    r = {"title": "t", "detection": dict(d, condition="not a and b")}
    assert match(r, {"y": "2"})
    assert not match(r, {"x": "1", "y": "2"})


def test_condition_parens_and_case_insensitive_ops():
    d = {"a": {"x": "1"}, "b": {"y": "2"}}
    r = {"title": "t", "detection": dict(d, condition="(a OR b) AND NOT a")}
    assert not match(r, {"x": "1"})
    assert match(r, {"y": "2"})


def test_one_of_and_all_of():
    d = {"a": {"x": "1"}, "b": {"y": "2"}, "c": {"z": "3"}}
    r = {"title": "t", "detection": dict(d, condition="1 of them")}
    assert match(r, {"x": "1"})
    r = {"title": "t", "detection": dict(d, condition="all of them")}
    assert match(r, {"x": "1", "y": "2", "z": "3"})
    assert not match(r, {"x": "1", "y": "2"})
    r = {"title": "t", "detection": dict(d, condition="2 of them")}
    assert match(r, {"x": "1", "y": "2"})
    assert not match(r, {"x": "1"})
    r = {"title": "t", "detection": dict(d, condition="1 of a*")}
    assert match(r, {"x": "1"})
    r = {"title": "t", "detection": dict(d, condition="all of b*")}
    assert match(r, {"y": "2"})


def test_pattern_matching_no_selection_is_error():
    d = {"a": {"x": "1"}, "condition": "1 of nope_*"}
    with pytest.raises(RuleError):
        match({"title": "t", "detection": d}, {})


def test_selection_names_case_sensitive():
    d = {"Sel": {"x": "1"}, "condition": "sel"}
    with pytest.raises(RuleError):
        match({"title": "t", "detection": d}, {})


# --- item 9: validate ---

def test_validate_errors():
    from rules import validate

    bad = [
        {"title": "t", "detection": {"sel": {"x|bogus": "1"}, "condition": "sel"}},
        {"title": "t", "detection": {"sel": {"x|re": "("}, "condition": "sel"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "sel and("}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "missing"}},
        {"title": "t", "detection": {"sel": {"x": "1"}}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "1 of nope_*"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "0 of them"}},
    ]
    for rule in bad:
        with pytest.raises(RuleError):
            validate(rule)

    good = [
        {"title": "t", "detection": {"sel": {"x|all": "1"}, "condition": "sel"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "not sel"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "1 of them"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "all of them"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "not not sel"}},
        {"title": "t", "detection": {"sel": {"x": "1"}, "condition": "(sel)"}},
    ]
    for rule in good:
        validate(rule)


def test_match_run_raise_same_errors():
    bad = {"title": "t", "detection": {"sel": {"x|re": "("}, "condition": "sel"}}
    from rules import run, validate
    with pytest.raises(RuleError):
        validate(bad)
    with pytest.raises(RuleError):
        match(bad, {})
    with pytest.raises(RuleError):
        run(bad, [{"ts": 1}])
