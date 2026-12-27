import re

from .errors import RuleError


_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _validate_value(field_key, value):
    parts = field_key.split("|")
    if len(parts) == 1:
        field, modifier = parts[0], None
    elif len(parts) == 2 and parts[1] == "all":
        field, modifier = parts[0], None
    elif len(parts) == 2:
        field, modifier = parts
    elif len(parts) == 3 and parts[2] == "all":
        field, modifier = parts[:2]
    else:
        raise RuleError(f"invalid selection field: {field_key!r}")

    if not field or (modifier is not None and modifier not in _MODIFIERS):
        raise RuleError(f"unknown modifier in selection field: {field_key!r}")

    if modifier == "re":
        values = value if isinstance(value, list) else [value]
        for item in values:
            if item is not None:
                try:
                    re.compile(str(item))
                except re.error as exc:
                    raise RuleError(f"invalid regular expression for {field_key!r}: {exc}") from exc


def validate_selection(selection):
    """Validate a selection, including selections in unreachable branches."""
    if isinstance(selection, list):
        for alternative in selection:
            validate_selection(alternative)
        return
    if not isinstance(selection, dict):
        raise RuleError("a selection must be a dict or a list of dicts")
    for field, value in selection.items():
        if not isinstance(field, str):
            raise RuleError("selection fields must be strings")
        _validate_value(field, value)


def _wildcard_regex(value, modifier):
    pattern = re.escape(str(value).casefold()).replace(r"\*", ".*")
    if modifier is None:
        pattern = rf"\A(?:{pattern})\Z"
    elif modifier == "startswith":
        pattern = rf"\A(?:{pattern})"
    elif modifier == "endswith":
        pattern = rf"(?:{pattern})\Z"
    else:
        pattern = rf"(?:{pattern})"
    return re.compile(pattern, re.DOTALL)


def _one_matches(field, modifier, value, event):
    if field not in event or event[field] is None:
        return value is None
    if value is None:
        return False

    actual = str(event[field])
    expected = str(value)
    if modifier == "re":
        return re.search(expected, actual) is not None

    actual = actual.casefold()
    if "*" not in expected:
        expected = expected.casefold()
        if modifier is None:
            return actual == expected
        if modifier == "contains":
            return expected in actual
        if modifier == "startswith":
            return actual.startswith(expected)
        if modifier == "endswith":
            return actual.endswith(expected)

    return _wildcard_regex(value, modifier).search(actual) is not None


def _dict_matches(selection, event):
    for field_key, values in selection.items():
        parts = field_key.split("|")
        field = parts[0]
        modifier = parts[1] if len(parts) >= 2 and parts[1] != "all" else None
        match_all = parts[-1] == "all"
        if not isinstance(values, list):
            values = [values]

        results = (_one_matches(field, modifier, value, event) for value in values)
        if not (all(results) if match_all else any(results)):
            return False
    return True


def matches(selection, event):
    if isinstance(selection, list):
        return any(_dict_matches(alternative, event) for alternative in selection)
    return _dict_matches(selection, event)
