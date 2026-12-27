import pytest

from rules import RuleError, match


def rule(detection):
    return {"title": "t", "detection": dict(detection, condition="sel")}


# --- plain equality and string coercion --------------------------------


def test_equality_int_vs_string():
    r = rule({"sel": {"port": 22}})
    assert match(r, {"port": 22})
    assert match(r, {"port": "22"})
    assert not match(r, {"port": 23})


# --- modifiers ----------------------------------------------------------

def test_contains():
    r = rule({"sel": {"msg|contains": "Failed password"}})
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "accepted"})
    # case-insensitive
    assert match(r, {"msg": "FAILED PASSWORD for root"})


def test_startswith_endswith():
    start = rule({"sel": {"src|startswith": "10."}})
    assert match(start, {"src": "10.0.0.1"})
    assert not match(start, {"src": "192.10.0.1"})
    end = rule({"sel": {"msg|endswith": "denied"}})
    assert match(end, {"msg": "permission denied"})
    assert not match(end, {"msg": "denied permission"})


def test_re_is_case_sensitive_and_unanchored():
    r = rule({"sel": {"msg|re": "fail[a-z]+"}})
    assert match(r, {"msg": "auth: failed login"})
    assert not match(r, {"msg": "auth: FAILED login"})


def test_unknown_modifier():
    r = rule({"sel": {"msg|bogus": "x"}})
    with pytest.raises(RuleError):
        match(r, {})


def test_field_all_without_modifier():
    r = rule({"sel": {"service|all": ["sshd", "sshd"]}})
    assert match(r, {"service": "sshd"})


# --- lists of values (OR / ALL) -----------------------------------------

def test_value_list_is_or():
    r = rule({"sel": {"src|startswith": ["10.", "192.168."]}})
    assert match(r, {"src": "10.1.2.3"})
    assert match(r, {"src": "192.168.1.1"})
    assert not match(r, {"src": "8.8.8.8"})


def test_value_list_with_all_requires_every_value():
    r = rule({"sel": {"msg|contains|all": ["failed", "root"]}})
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "Failed password for admin"})


# --- wildcard -----------------------------------------------------------

def test_wildcard_matches_any_characters():
    r = rule({"sel": {"service": "ssh*"}})
    assert match(r, {"service": "ssh"})
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "cron"})


def test_wildcard_matches_nothing_too():
    r = rule({"sel": {"msg|startswith": "Failed*password"}})
    assert match(r, {"msg": "Failed password"})
    assert match(r, {"msg": "Failed  password"})
    assert not match(r, {"msg": "password"})


def test_wildcard_with_re_is_regex_quantifier():
    r = rule({"sel": {"msg|re": "ab*c"}})
    assert match(r, {"msg": "xabc"})
    assert not match(r, {"msg": "xadc"})


def test_wildcard_case_insensitive():
    r = rule({"sel": {"service": "SSH*"}})
    assert match(r, {"service": "sshd"})


# --- None and missing fields --------------------------------------------

def test_none_matches_missing_field():
    r = rule({"sel": {"user": None}})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": ""})


def test_missing_field_matches_nothing_else():
    r = rule({"sel": {"user": "root"}})
    assert not match(r, {})
    assert not match(r, {"user": None})


def test_empty_string_is_not_none():
    r = rule({"sel": {"user": ""}})
    assert match(r, {"user": ""})
    assert not match(r, {})


# --- list of selections (OR of dicts) -----------------------------------

def test_selection_list_matches_any():
    r = rule({"sel": [{"service": "sshd"}, {"service": "cron"}]})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "croni"})


def test_selection_list_all_keys_within_one_dict_must_match():
    r = rule({"sel": [{"service": "sshd", "user": "root"}, {"service": "cron"}]})
    assert match(r, {"service": "sshd", "user": "root"})
    assert not match(r, {"service": "sshd", "user": "admin"})
    assert match(r, {"service": "cron"})


# --- invalid regex ------------------------------------------------------

def test_invalid_regex():
    r = rule({"sel": {"msg|re": "a(b"}})
    with pytest.raises(RuleError):
        match(r, {})
