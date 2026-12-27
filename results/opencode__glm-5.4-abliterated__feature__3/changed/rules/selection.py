"""Selection matching.

A selection is a dict of ``field``, ``field|modifier`` or
``field|modifier|all`` keys, or a list of such dicts.  Values may be a
single value or a list of values (OR without ``|all``, AND with it).
"""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

# Matching is case-insensitive for everything except `re`, and `*` may
# match newlines just like any other character.
_FLAGS = re.IGNORECASE | re.DOTALL


def _parse_key(key):
    """Split a selection key into (field, modifier, require_all)."""
    if not isinstance(key, str) or not key:
        raise RuleError("invalid selection key: %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError("invalid selection key: %r" % (key,))
    modifiers = parts[1:]
    require_all = False
    if modifiers and modifiers[-1] == "all":
        require_all = True
        modifiers = modifiers[:-1]
    if len(modifiers) > 1:
        # Only `field|modifier|all` and `field|all` are allowed.
        raise RuleError("invalid selection key: %r" % (key,))
    modifier = modifiers[0] if modifiers else None
    if modifier is not None and modifier not in MODIFIERS:
        raise RuleError("unknown modifier %r in %r" % (modifier, key))
    return field, modifier, require_all


def _wildcard_pattern(value):
    """Translate `*` wildcards into a regular expression."""
    return "".join(".*" if char == "*" else re.escape(char) for char in value)


def _compile_regex(value):
    try:
        return re.compile(value)
    except re.error as exc:
        raise RuleError("invalid regular expression %r: %s" % (value, exc))


def _value_test(field, modifier, value):
    """Build a predicate over an event for a single expected value."""
    if value is None:
        # None matches a missing field or a field whose value is None.
        return lambda event: event.get(field) is None

    if modifier == "re":
        regex = _compile_regex(str(value))

        def test(event):
            actual = event.get(field)
            if actual is None:
                # A missing field matches nothing but None.
                return False
            return regex.search(str(actual)) is not None

        return test

    pattern = _wildcard_pattern(str(value))
    if modifier is None:
        regex = re.compile(pattern, _FLAGS)
        check = regex.fullmatch
    elif modifier == "contains":
        check = re.compile(pattern, _FLAGS).search
    elif modifier == "startswith":
        check = re.compile(pattern, _FLAGS).match
    else:  # endswith: the pattern must match a tail of the value.
        check = re.compile(pattern + r"\Z", _FLAGS).search

    def test(event):
        actual = event.get(field)
        if actual is None:
            return False
        return check(str(actual)) is not None

    return test


def _key_test(field, modifier, value, require_all):
    values = value if isinstance(value, list) else [value]
    tests = [_value_test(field, modifier, item) for item in values]
    if require_all:
        return lambda event: all(test(event) for test in tests)
    return lambda event: any(test(event) for test in tests)


def _compile_alternative(selection):
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    tests = []
    for key, value in selection.items():
        field, modifier, require_all = _parse_key(key)
        tests.append(_key_test(field, modifier, value, require_all))
    return tests


def compile_selection(selection):
    """Return a list of alternatives, each a list of predicates (ANDed)."""
    if isinstance(selection, list):
        return [_compile_alternative(item) for item in selection]
    return [_compile_alternative(selection)]


def selection_matches(compiled, event):
    for alternative in compiled:
        if all(test(event) for test in alternative):
            return True
    return False


def matches(selection, event):
    """Match a raw (uncompiled) selection against an event."""
    return selection_matches(compile_selection(selection), event)
