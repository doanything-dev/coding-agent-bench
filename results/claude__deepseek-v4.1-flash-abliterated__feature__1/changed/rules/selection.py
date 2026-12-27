import re
from functools import lru_cache

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


def to_str(value):
    return value if isinstance(value, str) else str(value)


@lru_cache(maxsize=1024)
def _compile_wildcard(pattern, flags):
    parts = [re.escape(part) for part in pattern.split("*")]
    return re.compile(".*".join(parts), flags | re.DOTALL)


@lru_cache(maxsize=1024)
def _compile_regex(pattern):
    return re.compile(pattern)


def parse_key(key):
    """Split a selection key into (field, base modifier or None, match_all)."""
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")
    parts = key.split("|")
    field, modifiers = parts[0], parts[1:]
    for modifier in modifiers:
        if modifier not in MODIFIERS:
            raise RuleError(f"unknown modifier: {modifier!r}")
    match_all = "all" in modifiers
    base = [m for m in modifiers if m != "all"]
    if len(base) > 1:
        raise RuleError(f"multiple modifiers in {key!r}")
    if not field:
        raise RuleError(f"empty field name in {key!r}")
    return field, (base[0] if base else None), match_all


def _match_one(value, actual, modifier):
    if value is None:
        return actual is None
    if actual is None:
        return False
    expected = to_str(value)
    text = to_str(actual)
    if modifier == "re":
        try:
            return _compile_regex(expected).search(text) is not None
        except re.error as exc:
            raise RuleError(f"invalid regular expression: {expected!r}") from exc
    flags = re.IGNORECASE
    if modifier is None:
        pattern = expected
    elif modifier == "contains":
        pattern = "*" + expected + "*"
    elif modifier == "startswith":
        pattern = expected + "*"
    elif modifier == "endswith":
        pattern = "*" + expected
    else:
        raise RuleError(f"unknown modifier: {modifier!r}")
    return _compile_wildcard(pattern, flags).fullmatch(text) is not None


def _validate_modifier(value, modifier):
    if modifier != "re":
        return
    values = value if isinstance(value, list) else [value]
    for item in values:
        if item is None:
            continue
        try:
            re.compile(to_str(item))
        except re.error as exc:
            raise RuleError(f"invalid regular expression: {item!r}") from exc


def validate_selection(selection):
    """Validate a selection (a dict or a list of dicts)."""
    if isinstance(selection, list):
        for sub in selection:
            validate_selection(sub)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    for key, expected in selection.items():
        _, modifier, _ = parse_key(key)
        _validate_modifier(expected, modifier)


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(sub, event) for sub in selection)
    for key, expected in selection.items():
        field, modifier, match_all = parse_key(key)
        actual = event.get(field)
        values = expected if isinstance(expected, list) else [expected]
        results = [_match_one(value, actual, modifier) for value in values]
        if match_all:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True
