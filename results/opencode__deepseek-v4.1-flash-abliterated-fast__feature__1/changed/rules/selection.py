import re

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re"}


def parse_key(key):
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")
    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]
    match_all = False
    if rest and rest[-1] == "all":
        match_all = True
        rest = rest[:-1]
    if len(rest) > 1:
        raise RuleError("invalid modifier in selection key: %s" % key)
    modifier = rest[0] if rest else None
    if modifier is not None and modifier not in MODIFIERS:
        raise RuleError("unknown modifier: %s" % modifier)
    return field, modifier, match_all


def _glob_regex(pattern, modifier):
    literal = ".*".join(re.escape(part) for part in pattern.split("*"))
    if modifier is None:
        body = r"\A" + literal + r"\Z"
    elif modifier == "startswith":
        body = r"\A" + literal
    elif modifier == "endswith":
        body = literal + r"\Z"
    else:  # contains
        body = literal
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def _compile_value(value, modifier):
    if modifier == "re":
        try:
            return re.compile(str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression: %s" % value) from exc
    return _glob_regex(str(value), modifier)


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, value in selection.items():
        _field, modifier, _all = parse_key(key)
        values = value if isinstance(value, list) else [value]
        for expected in values:
            if expected is None:
                continue
            _compile_value(expected, modifier)


def _matches_value(event_value, present, expected, modifier, match_all):
    values = expected if isinstance(expected, list) else [expected]

    def one(candidate):
        if candidate is None:
            return (not present) or event_value is None
        if not present or event_value is None:
            return False
        text = str(event_value)
        if modifier == "re":
            try:
                return re.search(str(candidate), text) is not None
            except re.error as exc:
                raise RuleError("invalid regular expression: %s" % candidate) from exc
        regex = _glob_regex(str(candidate), modifier)
        return regex.search(text) is not None

    if match_all:
        return all(one(candidate) for candidate in values)
    return any(one(candidate) for candidate in values)


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    for key, expected in selection.items():
        field, modifier, match_all = parse_key(key)
        present = field in event
        event_value = event.get(field)
        if not _matches_value(event_value, present, expected, modifier, match_all):
            return False
    return True
