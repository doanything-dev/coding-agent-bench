import re

from .errors import RuleError

_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def parse_key(key):
    """Split a selection key into (field, modifier, match_all)."""
    if not isinstance(key, str):
        raise RuleError(f"selection key must be a string: {key!r}")
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError(f"empty field name in {key!r}")
    modifier = None
    match_all = False
    for part in parts[1:]:
        if part == "all":
            match_all = True
        elif part in _MODIFIERS:
            if modifier is not None and modifier != part:
                raise RuleError(f"multiple modifiers in {key!r}")
            modifier = part
        else:
            raise RuleError(f"unknown modifier {part!r} in {key!r}")
    return field, modifier, match_all


def _compile_regex(pattern):
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"invalid regular expression {pattern!r}: {exc}") from exc


def _compile_glob(value, modifier):
    pieces = []
    for ch in str(value):
        if ch == "*":
            pieces.append(".*")
        else:
            pieces.append(re.escape(ch))
    body = "".join(pieces)
    if modifier is None:
        body = r"\A" + body + r"\Z"
    elif modifier == "startswith":
        body = r"\A" + body
    elif modifier == "endswith":
        body = body + r"\Z"
    # "contains" (or any other non-re modifier) stays unanchored.
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def _value_matches(present, event_value, expected, modifier):
    if expected is None:
        return (not present) or event_value is None
    if not present or event_value is None:
        return False
    text = str(event_value)
    if modifier == "re":
        return _compile_regex(str(expected)).search(text) is not None
    return _compile_glob(expected, modifier).search(text) is not None


def _field_matches(key, expected, event):
    field, modifier, match_all = parse_key(key)
    present = field in event
    event_value = event.get(field)
    if isinstance(expected, list):
        results = (
            _value_matches(present, event_value, value, modifier)
            for value in expected
        )
        return all(results) if match_all else any(results)
    return _value_matches(present, event_value, expected, modifier)


def _dict_matches(selection, event):
    return all(_field_matches(key, expected, event) for key, expected in selection.items())


def matches(selection, event):
    if isinstance(selection, list):
        return any(_dict_matches(item, event) for item in selection)
    return _dict_matches(selection, event)


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError(f"selection must be a dict or list of dicts: {selection!r}")
    for key, expected in selection.items():
        _, modifier, _ = parse_key(key)
        values = expected if isinstance(expected, list) else [expected]
        if modifier == "re":
            for value in values:
                if value is not None:
                    _compile_regex(str(value))
