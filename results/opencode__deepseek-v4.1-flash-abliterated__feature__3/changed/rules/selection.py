import re

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re"}


def parse_key(key):
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")
    parts = key.split("|")
    field = parts[0]
    mods = parts[1:]
    if not mods:
        return field, None, False
    if len(mods) == 1:
        mod = mods[0]
        if mod == "all":
            return field, None, True
        if mod in MODIFIERS:
            return field, mod, False
        raise RuleError("unknown modifier: %s" % mod)
    if len(mods) == 2 and mods[0] in MODIFIERS and mods[1] == "all":
        return field, mods[0], True
    raise RuleError("unknown modifier in key: %s" % key)


def _values(value):
    if isinstance(value, list):
        return value
    return [value]


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError("selection list entries must be dicts")
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, value in selection.items():
        _field, mod, _all = parse_key(key)
        for item in _values(value):
            if item is None:
                continue
            if mod == "re":
                try:
                    re.compile(str(item))
                except re.error as exc:
                    raise RuleError("invalid regular expression: %s" % exc)


def _wildcard_regex(value):
    return ".*".join(re.escape(part) for part in value.split("*"))


def _match_value(field, mod, expected, event):
    present = field in event
    actual = event.get(field)

    if expected is None:
        return (not present) or actual is None
    if not present or actual is None:
        return False

    text = str(actual)
    if mod == "re":
        return re.search(str(expected), text) is not None

    pattern = _wildcard_regex(str(expected))
    if mod is None:
        return re.fullmatch(pattern, text, re.IGNORECASE | re.DOTALL) is not None
    if mod == "contains":
        return re.search(pattern, text, re.IGNORECASE | re.DOTALL) is not None
    if mod == "startswith":
        return re.match(pattern, text, re.IGNORECASE | re.DOTALL) is not None
    if mod == "endswith":
        return re.search("(?:%s)\\Z" % pattern, text, re.IGNORECASE | re.DOTALL) is not None
    raise RuleError("unknown modifier: %s" % mod)


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    for key, value in selection.items():
        field, mod, match_all = parse_key(key)
        results = [_match_value(field, mod, item, event) for item in _values(value)]
        if match_all:
            if not all(results):
                return False
        else:
            if not any(results):
                return False
    return True
