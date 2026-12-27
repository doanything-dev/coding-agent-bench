import pytest

from rules import RuleError, match


def rule(selection, condition="sel"):
    return {"title": "t", "detection": {"sel": selection, "condition": condition}}


# 1. plain equality, all keys must match (AND)
def test_equality_and_of_keys():
    r = rule({"service": "sshd", "msg": "Failed password"})
    assert match(r, {"service": "sshd", "msg": "Failed password"})
    assert not match(r, {"service": "sshd", "msg": "Accepted"})


# 4. values are compared as strings, 22 matches "22"
@pytest.mark.parametrize(
    "value,event",
    [
        (22, {"dport": "22"}),
        ("22", {"dport": 22}),
        (22, {"dport": 22}),
        ("22", {"dport": "22"}),
    ],
)
def test_int_string_coercion(value, event):
    assert match(rule({"dport": value}), event)


@pytest.mark.parametrize("value,event", [(22, {"dport": 23}), ("22", {"dport": 222})])
def test_int_string_mismatch(value, event):
    assert not match(rule({"dport": value}), event)


# 4. case-insensitive except re
@pytest.mark.parametrize(
    "key,value",
    [
        ("service", "SSHD"),
        ("service|contains", "SSH"),
        ("service|startswith", "SS"),
        ("service|endswith", "HD"),
    ],
)
def test_case_insensitive(key, value):
    assert match(rule({key: value}), {"service": "sshd"})
    assert match(rule({key: value.lower()}), {"service": "SSHD"})


def test_re_is_case_sensitive():
    r = rule({"service|re": "ssh"})
    assert match(r, {"service": "sshd"})
    assert not match(r, {"service": "SSHD"})
    assert match(rule({"service|re": "SSH"}), {"service": "SSHD"})


# 3. modifiers
@pytest.mark.parametrize(
    "key,value,expected",
    [
        ("msg|contains", "password", True),
        ("msg|contains", "failed password", True),
        ("msg|contains", "Password", True),
        ("msg|startswith", "failed", True),
        ("msg|startswith", "password", False),
        ("msg|endswith", "password", False),
        ("msg|endswith", "for root", True),
        ("msg|endswith", "ROOT", True),
        ("msg|re", r"for \w+", True),
        ("msg|re", r"^for", False),
        ("msg|re", r"root$", True),
    ],
)
def test_modifiers(key, value, expected):
    event = {"msg": "Failed password for root"}
    assert match(rule({key: value}), event) is expected


# 5. wildcards
@pytest.mark.parametrize(
    "value,expected",
    [
        ("Failed*", True),
        ("*password*", True),
        ("Failed password", True),
        ("*Failed password*", True),
        ("F*d", True),
        ("Failed password for", False),
        ("Failed pass*", True),
        ("*Failed", False),
        ("", False),
        ("*", True),
    ],
)
def test_wildcards(value, expected):
    r = rule({"msg": value})
    assert match(r, {"msg": "Failed password"}) is expected


def test_wildcard_with_modifiers():
    event = {"msg": "Failed password for root"}
    assert match(rule({"msg|contains": "*password*"}), event)
    assert match(rule({"msg|contains": "password*"}), event)
    assert not match(rule({"msg|contains": "for*password"}), event)
    assert match(rule({"msg|startswith": "Failed*"}), event)
    # a leading * absorbs anything, so this only requires "for" to appear
    assert match(rule({"msg|startswith": "*for"}), event)
    assert match(rule({"msg|endswith": "*root"}), event)
    assert match(rule({"msg|endswith": "ROOT"}), event)
    assert match(rule({"msg|endswith": "Root"}), event)
    assert not match(rule({"msg|endswith": "toor"}), event)


def test_asterisk_is_not_a_wildcard_with_re():
    # with `re`, * is a regex quantifier and matching is case-sensitive
    r = rule({"msg|re": "z*"})
    assert match(r, {"msg": "Failed password"})  # matches the empty string
    r = rule({"msg|re": "a*b"})
    assert match(r, {"msg": "aab"})
    assert match(r, {"msg": "b"})
    assert not match(r, {"msg": "ac"})
    r = rule({"msg|re": "failed"})
    assert not match(r, {"msg": "Failed password"})


# 1. lists: any value matches (OR)
def test_list_any():
    r = rule({"service": ["sshd", "sudo", "cron"]})
    assert match(r, {"service": "sudo"})
    assert not match(r, {"service": "apache"})


def test_list_all():
    r = rule({"msg|contains|all": ["failed", "password"]})
    assert match(r, {"msg": "Failed password for root"})
    r = rule({"msg|contains|all": ["failed", "accepted"]})
    assert not match(r, {"msg": "Failed password for root"})
    # |all without another modifier is valid
    r = rule({"service|all": ["sshd"]})
    assert match(r, {"service": "sshd"})
    r = rule({"service|all": ["sshd", "sudo"]})
    assert not match(r, {"service": "sshd"})


def test_list_with_wildcards():
    r = rule({"src|startswith": ["10.", "192.168."]})
    assert match(r, {"src": "10.0.0.1"})
    assert match(r, {"src": "192.168.1.1"})
    assert not match(r, {"src": "172.16.0.1"})


# 2. a selection can be a list of dicts (OR)
def test_list_of_dicts():
    r = rule([{"service": "sshd"}, {"service": "sudo", "user": "root"}])
    assert match(r, {"service": "sshd", "user": "nobody"})
    assert match(r, {"service": "sudo", "user": "root"})
    assert not match(r, {"service": "sudo", "user": "admin"})


# 6. None
def test_none_value():
    r = rule({"user": None})
    assert match(r, {"service": "sshd"})
    assert match(r, {"user": None})
    assert not match(r, {"user": "root"})
    assert not match(r, {"user": ""})


def test_empty_string_is_not_none():
    r = rule({"user": ""})
    assert match(r, {"user": ""})
    assert not match(r, {"user": None})
    assert not match(r, {"service": "sshd"})


def test_missing_field_matches_nothing_else():
    r = rule({"user": "root"})
    assert not match(r, {"service": "sshd"})
    r = rule({"user|contains": ""})
    assert not match(r, {"service": "sshd"})
    r = rule({"user|contains": "*"})
    assert not match(r, {"service": "sshd"})
    r = rule({"user": None, "service": "sshd"})
    assert match(r, {"service": "sshd"})


def test_none_in_list():
    r = rule({"user": [None, "root"]})
    assert match(r, {"user": "root"})
    assert match(r, {"service": "x"})
    assert not match(r, {"user": "admin"})


def test_unknown_modifier():
    r = rule({"msg|regex": "x"})
    with pytest.raises(RuleError):
        match(r, {"msg": "x"})


def test_invalid_regex():
    r = rule({"msg|re": "Failed("})
    with pytest.raises(RuleError):
        match(r, {"msg": "Failed password"})
