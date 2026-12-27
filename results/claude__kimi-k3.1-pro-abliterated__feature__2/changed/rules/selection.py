import re

from .errors import RuleError


_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _compile_value(field, modifier, value):
    if value is None:
        return None

    text = str(value)
    try:
        if modifier == "re":
            return re.compile(text)

        # Wildcards are the only special characters outside regular expressions.
        pattern = ".*".join(re.escape(part) for part in text.split("*"))
        if modifier == "contains":
            pattern = ".*" + pattern + ".*"
        elif modifier == "startswith":
            pattern = pattern + ".*"
        elif modifier == "endswith":
            pattern = ".*" + pattern
        elif modifier == "equals":
            pass
        else:  # All keys have already been checked by _compile_field.
            raise AssertionError(modifier)
        return re.compile(r"\A" + pattern + r"\Z", re.IGNORECASE | re.DOTALL)
    except re.error as exc:
        raise RuleError(f"invalid regular expression for {field!r}: {exc}") from exc


def _compile_field(key, expected):
    if not isinstance(key, str):
        raise RuleError("selection field names must be strings")

    parts = key.split("|")
    field = parts[0]
    require_all = False
    if len(parts) == 1:
        modifier = "equals"
    elif len(parts) == 2:
        if parts[1] == "all":
            modifier = "equals"
            require_all = True
        elif parts[1] in _MODIFIERS:
            modifier = parts[1]
        else:
            raise RuleError(f"unknown modifier: {parts[1]}")
    elif len(parts) == 3 and parts[1] in _MODIFIERS and parts[2] == "all":
        modifier = parts[1]
        require_all = True
    else:
        raise RuleError(f"invalid selection key: {key}")

    values = expected if isinstance(expected, list) else [expected]
    return field, require_all, [
        _compile_value(field, modifier, value) for value in values
    ]


def compile_selection(selection):
    """Validate a selection and return its event-independent matcher."""
    if isinstance(selection, list):
        return "any", [compile_selection(item) for item in selection]
    if not isinstance(selection, dict):
        raise RuleError("a selection must be a dict or a list of dicts")
    return "all", [
        _compile_field(key, expected) for key, expected in selection.items()
    ]


def _value_matches(matcher, present, actual):
    if matcher is None:
        return not present or actual is None
    if not present or actual is None:
        return False
    return matcher.search(str(actual)) is not None


def matches(compiled, event):
    kind, parts = compiled
    if kind == "any":
        return any(matches(part, event) for part in parts)

    for field, require_all, value_matchers in parts:
        present = field in event
        actual = event.get(field)
        if require_all:
            field_matches = all(
                _value_matches(matcher, present, actual)
                for matcher in value_matchers
            )
        else:
            field_matches = any(
                _value_matches(matcher, present, actual)
                for matcher in value_matchers
            )
        if not field_matches:
            return False
    return True
