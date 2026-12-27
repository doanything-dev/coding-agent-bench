import pytest

from rules import RuleError, match, validate


def rule(selection, condition="sel"):
    return {
        "title": "test",
        "detection": {"sel": selection, "condition": condition},
    }


@pytest.mark.parametrize(
    ("key", "expected", "matching", "non_matching"),
    [
        ("service", "sshd", "sshd", "cron"),
        ("msg|contains", "Failed password", "x Failed password for root", "Failed login"),
        ("path|startswith", "/etc/", "/etc/passwd", "/var/etc/file"),
        ("path|endswith", ".conf", "/etc/ssh.conf", "/etc/ssh.conf.bak"),
        ("msg|re", r"Failed \w+ password", "a Failed xyz password b", "Failed password"),
    ],
)
def test_modifiers(key, expected, matching, non_matching):
    compiled = rule({key: expected})
    assert match(compiled, {"service": matching, "msg": matching, "path": matching})
    assert not match(compiled, {"service": non_matching, "msg": non_matching, "path": non_matching})


@pytest.mark.parametrize("modifier", ["", "|contains", "|startswith", "|endswith"])
def test_case_insensitive_and_string_conversion(modifier):
    compiled = rule({"value" + modifier: "ABC"})
    values = {
        "": "abc",
        "|contains": "xxaBcxx",
        "|startswith": "AbCxyz",
        "|endswith": "xyzabC",
    }
    assert match(compiled, {"value": values[modifier]})
    assert match(rule({"port": 22}), {"port": "22"})
    assert match(rule({"port": "22"}), {"port": 22})


@pytest.mark.parametrize(
    ("key", "expected", "matching", "non_matching"),
    [
        ("service", "ss*", "sshd", "cron"),
        ("service", "*hd", "sshd", "sshd2"),
        ("service", "s*h*d", "ss-h-d", "sad"),
        ("msg|contains", "failed*password", "FAILED for admin password", "failed login"),
        ("path|startswith", "/etc/*ssh", "/etc/dir/sshd", "/var/sshd"),
        ("path|endswith", "ssh*.conf", "/x/sshd.conf", "/x/ssh.txt"),
    ],
)
def test_wildcards(key, expected, matching, non_matching):
    compiled = rule({key: expected})
    assert match(compiled, {"service": matching, "msg": matching, "path": matching})
    assert not match(compiled, {"service": non_matching, "msg": non_matching, "path": non_matching})


def test_every_other_character_is_literal():
    assert not match(rule({"msg": "a.b[c]"}), {"msg": "axbbc"})
    assert match(rule({"msg": "a.b[c]"}), {"msg": "a.b[c]"})


def test_wildcards_span_newlines():
    assert match(rule({"msg": "start*end"}), {"msg": "start\nend"})
    assert match(rule({"msg|contains": "middle"}), {"msg": "before\nMIDDLE\nafter"})


def test_regex_is_case_sensitive_and_uses_search():
    assert match(rule({"msg|re": "Failed"}), {"msg": "prefix Failed suffix"})
    assert not match(rule({"msg|re": "Failed"}), {"msg": "prefix failed suffix"})


def test_or_values_and_all_values():
    any_rule = rule({"src|startswith": ["10.", "192.168."]})
    assert match(any_rule, {"src": "10.2.3.4"})
    assert match(any_rule, {"src": "192.168.1.2"})
    assert not match(any_rule, {"src": "172.16.1.2"})

    all_rule = rule({"msg|contains|all": ["failed", "admin"]})
    assert match(all_rule, {"msg": "Admin login FAILED"})
    assert not match(all_rule, {"msg": "failed login"})
    assert not match(rule({"service|all": ["sshd", "cron"]}), {"service": "sshd"})
    assert match(rule({"service|all": ["sshd", "sshd"]}), {"service": "sshd"})


def test_fields_are_anded_and_selection_lists_are_ored():
    assert not match(rule({"service": "sshd", "msg": "failure"}), {"service": "sshd"})
    alternatives = rule([{"service": "sshd"}, {"service": "cron"}])
    assert match(alternatives, {"service": "sshd"})
    assert match(alternatives, {"service": "cron"})
    assert not match(alternatives, {"service": "other"})


def test_none_matches_missing_or_null_only():
    compiled = rule({"other": None})
    assert match(compiled, {})
    assert match(compiled, {"other": None})
    assert not match(compiled, {"other": ""})


@pytest.mark.parametrize("expected", ["*", "", ".*"])
def test_missing_field_does_not_match_non_none_values(expected):
    key = "msg|re" if expected == ".*" else "msg"
    assert not match(rule({key: expected}), {})


def test_validation_errors():
    with pytest.raises(RuleError):
        validate(rule({"msg|unknown": "x"}))
    with pytest.raises(RuleError):
        validate(rule({"msg|contains|every": "x"}))
    with pytest.raises(RuleError):
        validate(rule({"msg|re": "("}))


def test_invalid_rule_is_rejected_by_match_and_run():
    invalid = rule({"msg|re": "("})
    with pytest.raises(RuleError):
        match(invalid, {"msg": "anything"})
