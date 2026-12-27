"""Compilation and evaluation of rule selections."""

import re

from .errors import RuleError


_MISSING = object()
_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _wildcard_regex(value):
    """Translate a value to a regex, treating only '*' specially."""
    return ".*".join(re.escape(part) for part in str(value).split("*"))


def _compile_value(value, modifier):
    if value is None:
        return None
    if modifier == "re":
        try:
            return re.compile(str(value))
        except (re.error, OverflowError) as exc:
            raise RuleError(f"invalid regular expression {value!r}: {exc}") from exc

    body = _wildcard_regex(value)
    if modifier is None:
        body = rf"\A(?:{body})\Z"
    elif modifier == "startswith":
        body = rf"\A(?:{body})"
    elif modifier == "endswith":
        body = rf"(?:{body})\Z"
    # contains uses an unanchored expression.
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def _compile_criterion(field, modifier, values, require_all):
    patterns = [_compile_value(value, modifier) for value in values]

    def criterion(event):
        actual = event.get(field, _MISSING)

        def value_matches(pattern):
            if pattern is None:
                return actual is _MISSING or actual is None
            if actual is _MISSING or actual is None:
                return False
            return pattern.search(str(actual)) is not None

        results = (value_matches(pattern) for pattern in patterns)
        return all(results) if require_all else any(results)

    return criterion


def _compile_dict(selection):
    criteria = []
    for key, value in selection.items():
        if not isinstance(key, str):
            raise RuleError("selection field names must be strings")
        parts = key.split("|")
        if len(parts) == 1:
            field, modifier, require_all = parts[0], None, False
        elif len(parts) == 2:
            field, modifier = parts
            require_all = modifier == "all"
            if require_all:
                modifier = None
            elif modifier not in _MODIFIERS:
                raise RuleError(f"unknown modifier: {modifier}")
        elif len(parts) == 3 and parts[2] == "all" and parts[1] in _MODIFIERS:
            field, modifier, require_all = parts[0], parts[1], True
        else:
            raise RuleError(f"invalid field modifier: {key}")

        values = value if isinstance(value, list) else [value]
        criteria.append(_compile_criterion(field, modifier, values, require_all))

    return lambda event: all(criterion(event) for criterion in criteria)


def compile_selection(selection):
    """Return an event predicate, raising RuleError for an invalid selection."""
    if isinstance(selection, dict):
        return _compile_dict(selection)
    if isinstance(selection, list):
        alternatives = []
        for alternative in selection:
            if not isinstance(alternative, dict):
                raise RuleError("selection lists must contain dictionaries")
            alternatives.append(_compile_dict(alternative))
        return lambda event: any(alternative(event) for alternative in alternatives)
    raise RuleError("a selection must be a dictionary or a list of dictionaries")
