import pytest

from rules import RuleError, match, validate


def rule(sel, condition="sel", **extra):
    return {"title": "t", "detection": {"sel": sel, "condition": condition}, **extra}


@pytest.mark.parametrize(
    "sel, event, expected",
    [
        # 1. AND across keys, OR across list values
        ({"a": "1", "b": "2"}, {"a": "1", "b": "2"}, True),
        ({"a": "1", "b": "2"}, {"a": "1", "b": "3"}, False),
        ({"a": ["1", "2"]}, {"a": "2"}, True),
        ({"a": ["1", "2"]}, {"a": "3"}, False),
        ({"a|all": ["1", "2"]}, {"a": "1"}, False),
        # 2. list of selections
        ([{"a": "1"}, {"b": "2"}], {"b": "2"}, True),
        ([{"a": "1"}, {"b": "2"}], {"c": "3"}, False),
        # 3./4. modifiers, case-insensitivity
        ({"msg|contains": "failed password"}, {"msg": "Failed password for root"}, True),
        ({"msg|contains": "failed password"}, {"msg": "Failure"}, False),
        ({"msg|startswith": "failed"}, {"msg": "Failed password"}, True),
        ({"msg|startswith": "failed"}, {"msg": "a Failed password"}, False),
        ({"msg|endswith": "password"}, {"msg": "Failed password"}, True),
        ({"msg|endswith": "password"}, {"msg": "Failed password!"}, False),
        ({"msg|re": "[0-9]{3}"}, {"msg": "port 22"}, False),
        ({"msg|re": "[0-9]{3}"}, {"msg": "port 2222"}, True),
        ({"msg|re": "abc"}, {"msg": "ABC"}, False),
        ({"msg|re": "abc"}, {"msg": "xabcx"}, True),
        ({"msg|re": "^abc$"}, {"msg": "abc"}, True),
        # as strings
        ({"port": "22"}, {"port": 22}, True),
        ({"port": 22}, {"port": "22"}, True),
        ({"port|contains": "2"}, {"port": 22}, True),
        ({"port|re": "2"}, {"port": 22}, True),
        # 5. wildcards
        ({"cmd": "*password*"}, {"cmd": "enter password for root"}, True),
        ({"cmd": "*password*"}, {"cmd": "sudo passwd"}, False),
        ({"cmd|startswith": "sudo *"}, {"cmd": "sudo passwd"}, True),
        ({"cmd|contains": "pass*d"}, {"cmd": "x password y"}, True),
        ({"cmd|contains": "pass*d"}, {"cmd": "x pass y"}, False),
        ({"a": "*"}, {"a": ""}, True),
        ({"a": "*"}, {"a": "anything"}, True),
        ({"a": "*"}, {"a": None}, False),
        ({"a|re": "a+b"}, {"a": "b"}, False),
        ({"a|re": "a*b"}, {"a": "aaab"}, True),
        # 6. None
        ({"a": None}, {}, True),
        ({"a": None}, {"a": None}, True),
        ({"a": None}, {"a": ""}, False),
        ({"a|contains": None}, {}, True),
        ({"a": ""}, {}, False),
        ({"a": ""}, {"a": ""}, True),
        ({"a": "x"}, {"a": None}, False),
        ({"a": ["x", None]}, {"b": 1}, True),
        # |all combined with modifier and with None
        ({"a|contains|all": ["x", "y"]}, {"a": "xY"}, True),
        ({"a|contains|all": ["x", "y"]}, {"a": "xz"}, False),
        ({"a|all": [None]}, {}, True),
        ({"a|all": [None, "x"]}, {}, False),
    ],
)
def test_selections(sel, event, expected):
    validate(rule(sel))
    assert match(rule(sel), event) is expected


@pytest.mark.parametrize(
    "sel",
    [
        {"a|bogus": "1"},
        {"a|contains|bogus": "1"},
        {"a|re": "("},
        [{"a": "1"}, {"b|nope": "1"}],
    ],
)
def test_invalid_selections(sel):
    with pytest.raises(RuleError):
        validate(rule(sel))
    with pytest.raises(RuleError):
        match(rule(sel), {"a": "1"})
