import pytest

from rules import RuleError, validate


def test_valid_rule_does_not_raise():
    validate({"title": "t", "detection": {"sel": {"a": "1"}, "condition": "sel"}})
    # list-of-selections form
    validate({"title": "t", "detection": {"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"}})
    # threshold is not validated strictly
    validate(
        {
            "title": "t",
            "detection": {"sel": {"a": "1"}, "condition": "1 of them"},
            "threshold": {"count": 5, "seconds": 60, "by": "a"},
        }
    )


def test_missing_condition():
    with pytest.raises(RuleError):
        validate({"title": "t"})
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}}})


def test_unknown_modifier():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a|glob": "*"}, "condition": "sel"}})


def test_invalid_regular_expression():
    with pytest.raises(RuleError):
        validate(
            {
                "title": "t",
                "detection": {"sel": {"a|re": "("}, "condition": "sel"},
            }
        )


def test_condition_syntax_error():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}, "condition": "sel and"}})


def test_unknown_selection_name():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}, "condition": "other"}})


def test_invalid_selection_shape():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": "sshd", "condition": "sel"}})
    with pytest.raises(RuleError):
        validate(
            {
                "title": "t",
                "detection": {"sel": [{"a": "1"}, "b"], "condition": "sel"},
            }
        )


def test_non_string_condition():
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"sel": {"a": "1"}, "condition": 5}})