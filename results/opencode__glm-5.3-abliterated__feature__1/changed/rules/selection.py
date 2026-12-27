"""Selection matching per SPEC.md."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")




def _parse_key(key):
    """Split a selection key into (field, modifier, all_flag)."""
    parts = key.split("|")
    modifier = None
    all_flag = False
    if len(parts) >= 2:
        mod = parts[-1].lower()
        if mod == "all":
            all_flag = True
            parts = parts[:-1]
            if len(parts) >= 2:
                modifier = parts[-1]
                parts = parts[:-1]
        else:
            modifier = parts[-1]
            parts = parts[:-1]
    if len(parts) != 1:
        raise RuleError("invalid selection key: %r" % key)
    if modifier is not None and modifier.lower() not in MODIFIERS:
        raise RuleError("unknown modifier: %r" % modifier)
    return parts[0], modifier, all_flag


def _wildcard_source(pattern):
    """Return the regex source for a wildcard pattern (* matches any chars)."""
    return ".*".join(re.escape(p) for p in pattern.split("*"))


def _wildcard_regex(pattern, flags):
    """Compile a wildcard pattern where * matches any number of characters."""
    return re.compile(_wildcard_source(pattern), flags)


def _match_one(field_value, value):
    """Match a single value against the event field value."""
    if value is None:
        return field_value is None
    if field_value is None:
        return False
    actual = str(field_value).lower()
    expected = str(value).lower()
    if "*" in expected:
        rx = _wildcard_regex(expected, re.DOTALL)
        return rx.fullmatch(actual) is not None
    return actual == expected


def _match_one_modifier(field_value, value, modifier):
    """Match a single value with a modifier applied."""
    if value is None:
        return field_value is None
    if field_value is None:
        return False
    if modifier == "re":
        actual = str(field_value)
        pattern = str(value)
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise RuleError("invalid regular expression: %r" % pattern) from exc
        return rx.search(actual) is not None
    actual = str(field_value).lower()
    expected = str(value).lower()
    if "*" in expected:
        if modifier == "contains":
            return _wildcard_regex(expected, re.DOTALL).search(actual) is not None
        if modifier == "startswith":
            return _wildcard_regex(expected, re.DOTALL).match(actual) is not None
        if modifier == "endswith":
            rx = re.compile("(?:%s)$" % _wildcard_source(expected), re.DOTALL)
            return rx.search(actual) is not None
    else:
        if modifier == "contains":
            return expected in actual
        if modifier == "startswith":
            return actual.startswith(expected)
        if modifier == "endswith":
            return actual.endswith(expected)
    return False


def _match_field(event, key, values):
    """Match one selection key against the event."""
    field, modifier, all_flag = _parse_key(key)
    field_value = event.get(field)
    if not isinstance(values, (list, tuple)):
        values = [values]
    results = [
        _match_one_modifier(field_value, v, modifier) if modifier else _match_one(field_value, v)
        for v in values
    ]
    return all(results) if all_flag else any(results)


def _match_single(selection, event):
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict")
    return all(_match_field(event, key, value) for key, value in selection.items())


def matches(selection, event):
    """Match a selection (dict, or list of dicts) against an event."""
    if isinstance(selection, (list, tuple)):
        return any(_match_single(sub, event) for sub in selection)
    return _match_single(selection, event)


def validate_selections(detection):
    """Validate all selections: keys/modifiers and regexes."""
    for name, selection in detection.items():
        if name == "condition" or not isinstance(selection, (dict, list)):
            continue
        subs = selection if isinstance(selection, list) else [selection]
        for sub in subs:
            if not isinstance(sub, dict):
                raise RuleError("selection %r must be a dict" % name)
            for key, value in sub.items():
                _, modifier, _ = _parse_key(key)
                vals = value if isinstance(value, (list, tuple)) else [value]
                if modifier == "re":
                    for v in vals:
                        if v is None:
                            continue
                        try:
                            re.compile(str(v))
                        except re.error as exc:
                            raise RuleError(
                                "invalid regular expression in %r: %r" % (name, v)
                            ) from exc
    return True
