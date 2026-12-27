import pytest

from rules import RuleError, match


def rule(sel, condition="sel"):
    return {"title": "t", "detection": {"sel": sel, "condition": condition}}


EVENT = {"service": "sshd", "src": "10.0.0.1", "msg": "Failed password for root"}


# --- equality -------------------------------------------------------------

def test_plain_equality():
    assert match(rule({"service": "sshd"}), EVENT)
    assert not match(rule({"service": "cron"}), EVENT)


def test_equality_is_case_insensitive():
    assert match(rule({"service": "SSHD"}), EVENT)
    assert match(rule({"service": "Sshd"}), EVENT)


def test_integers_compared_as_strings():
    assert match(rule({"port": 22}), {"port": "22"})
    assert match(rule({"port": "22"}), {"port": 22})
    assert not match(rule({"port": 22}), {"port": "23"})


# --- lists (OR) and |all ---------------------------------------------------

def test_list_values_or():
    assert match(rule({"service": ["sshd", "vsftpd"]}), EVENT)
    assert match(rule({"service": ["cron", "vsftpd"]}), {"service": "vsftpd"})
    assert not match(rule({"service": ["cron", "ftp"]}), EVENT)


def test_list_values_all_modifier():
    sel = {"msg|contains|all": ["failed", "password"]}
    assert match(rule(sel), EVENT)
    sel2 = {"msg|contains|all": ["failed", "denied"]}
    assert not match(rule(sel2), EVENT)


def test_field_all_without_modifier():
    # "field|all" without another modifier is valid; behaves like plain.
    assert match(rule({"service|all": "sshd"}), EVENT)


# --- modifiers -------------------------------------------------------------

def test_contains():
    assert match(rule({"msg|contains": "password"}), EVENT)
    assert match(rule({"msg|contains": "PASSWORD"}), EVENT)
    assert not match(rule({"msg|contains": "accepted"}), EVENT)


def test_startswith():
    assert match(rule({"src|startswith": "10."}), EVENT)
    assert not match(rule({"src|startswith": "192."}), EVENT)


def test_endswith():
    assert match(rule({"msg|endswith": "root"}), EVENT)
    assert not match(rule({"msg|endswith": "admin"}), EVENT)


def test_re_is_case_sensitive_and_searches():
    assert match(rule({"msg|re": "Failed"}), EVENT)
    assert not match(rule({"msg|re": "failed"}), EVENT)  # case-sensitive
    assert match(rule({"msg|re": "password"}), EVENT)    # search, not anchored
    assert not match(rule({"msg|re": "^password"}), EVENT)


def test_glob_star_matches_anything_including_nothing():
    assert match(rule({"src": "10.*"}), EVENT)
    assert match(rule({"src": "*"}), EVENT)
    assert match(rule({"msg|contains": "*password*"}), EVENT)
    assert not match(rule({"src": "192.*"}), EVENT)
    # literal dot, star is the only wildcard
    assert match(rule({"src": "10.0.*"}), EVENT)
    assert not match(rule({"src": "10X0.0.*"}), EVENT)


def test_glob_with_startswith():
    assert match(rule({"src|startswith": "10.*"}), EVENT)
    assert not match(rule({"src|startswith": "192.*"}), EVENT)


# --- None / missing ---------------------------------------------------------

def test_none_value_matches_missing_or_none():
    missing = {"service": "sshd"}
    assert match(rule({"dst": None}), missing)
    assert match(rule({"dst": None}), {"service": "sshd", "dst": None})
    assert not match(rule({"dst": None}), {"service": "sshd", "dst": ""})


def test_missing_field_matches_nothing_else():
    event = {"service": "sshd"}
    assert not match(rule({"dst": "x"}), event)
    assert not match(rule({"dst|contains": "x"}), event)
    assert not match(rule({"dst|re": "x"}), event)


def test_empty_string_is_not_none():
    assert match(rule({"msg": ""}), {"msg": ""})
    assert not match(rule({"msg": None}), {"msg": ""})


# --- multiple keys are ANDed ------------------------------------------------

def test_keys_anded():
    sel = {"service": "sshd", "msg|contains": "Failed"}
    assert match(rule(sel), EVENT)
    sel2 = {"service": "cron", "msg|contains": "Failed"}
    assert not match(rule(sel2), EVENT)


# --- list of selections -----------------------------------------------------

def test_selection_list_any_of():
    sel = [{"service": "cron"}, {"msg|contains": "Failed"}]
    assert match(rule(sel), EVENT)
    assert not match(rule([{"service": "cron"}, {"msg|contains": "Accepted"}]), EVENT)


# --- validation errors -------------------------------------------------------

def test_unknown_modifier():
    with pytest.raises(RuleError):
        match(rule({"service|equals": "sshd"}), EVENT)


def test_invalid_regex():
    with pytest.raises(RuleError):
        match(rule({"msg|re": "[unclosed"}), EVENT)


def test_unknown_selection_name():
    with pytest.raises(RuleError):
        match(rule({"service": "sshd"}, "nonexistent"), EVENT)


def test_missing_condition():
    with pytest.raises(RuleError):
        match({"title": "t", "detection": {"sel": {}}}, EVENT)
    with pytest.raises(RuleError):
        match({"title": "t"}, EVENT)


def test_invalid_regex_in_list_selection():
    with pytest.raises(RuleError):
        match(rule({"msg|re": ["Failed", "(bad"]}), EVENT)


def test_invalid_key_shapes():
    with pytest.raises(RuleError):
        match(rule({"service|contains|bogus": "x"}), EVENT)
    with pytest.raises(RuleError):
        match(rule({"service|re|re": "x"}), EVENT)