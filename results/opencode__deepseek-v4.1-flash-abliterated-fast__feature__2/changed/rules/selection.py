import re

from .errors import RuleError

VALID_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


def _parse_key(key):
    if not isinstance(key, str):
        raise RuleError(f"invalid selection key: {key!r}")
    parts = key.split("|")
    field = parts[0]
    modifiers = parts[1:]
    for mod in modifiers:
        if mod not in VALID_MODIFIERS:
            raise RuleError(f"unknown modifier: {mod!r}")
    return field, modifiers


def _values(key, value):
    if isinstance(value, list):
        return value
    return [value]


def _wildcard_regex(pattern, modifier):
    # Escape everything, then let '*' match any number of characters.
    parts = []
    for ch in str(pattern):
        if ch == "*":
            parts.append(".*")
        else:
            parts.append(re.escape(ch))
    body = "".join(parts)
    if modifier == "contains":
        return re.compile(body, re.IGNORECASE | re.DOTALL)
    if modifier == "startswith":
        return re.compile("^" + body, re.IGNORECASE | re.DOTALL)
    if modifier == "endswith":
        return re.compile(body + "$", re.IGNORECASE | re.DOTALL)
    return re.compile("^" + body + "$", re.IGNORECASE | re.DOTALL)


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, value in selection.items():
        field, modifiers = _parse_key(key)
        if not field:
            raise RuleError(f"invalid selection key: {key!r}")
        modifier = None
        for mod in modifiers:
            if mod != "all":
                modifier = mod
        if modifier == "re":
            for v in _values(key, value):
                if v is not None:
                    try:
                        re.compile(str(v))
                    except re.error as exc:
                        raise RuleError(f"invalid regular expression: {v!r}: {exc}")


def _match_value(field, modifiers, value, event):
    if value is None:
        return field not in event or event[field] is None
    if field not in event:
        return False
    event_value = event[field]
    if event_value is None:
        return False
    text = str(event_value)
    target = str(value)

    modifier = None
    for mod in modifiers:
        if mod != "all":
            modifier = mod

    if modifier == "re":
        flags = 0
        try:
            return re.search(target, text, flags) is not None
        except re.error as exc:
            raise RuleError(f"invalid regular expression: {target!r}: {exc}")

    return _wildcard_regex(target, modifier).search(text) is not None


def matches(selection, event):
    return _matches(selection, event)


def _matches(selection, event):
    if isinstance(selection, list):
        return any(_matches(item, event) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, value in selection.items():
        field, modifiers = _parse_key(key)
        vals = _values(key, value)
        if "all" in modifiers:
            ok = all(_match_value(field, modifiers, v, event) for v in vals)
        else:
            ok = any(_match_value(field, modifiers, v, event) for v in vals)
        if not ok:
            return False
    return True
