"""Selection matching: field/modifier/value predicates against a flat event."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

# Compiled matchers are cached because run() evaluates the same values
# once per event.
_CACHE = {}
_CACHE_LIMIT = 4096

# Match modes for a compiled pattern.
_FULLMATCH = "fullmatch"
_SEARCH = "search"


def _parse_key(key):
    """Split ``field|modifier|all`` into ``(field, modifier, all_flag)``."""
    if not isinstance(key, str) or not key:
        raise RuleError("invalid selection key: {0!r}".format(key))
    parts = key.split("|")
    all_flag = False
    if parts[-1] == "all":
        all_flag = True
        parts.pop()
    modifier = None
    if len(parts) > 1:
        modifier = parts.pop()
        if modifier not in MODIFIERS:
            raise RuleError(
                "unknown modifier {0!r} in selection key {1!r}".format(modifier, key)
            )
    if len(parts) != 1 or not parts[0]:
        raise RuleError("invalid selection key: {0!r}".format(key))
    return parts[0], modifier, all_flag


def _wildcard_regex(pattern):
    """Translate a wildcard pattern into a regex source string.

    ``*`` matches any number of characters, including none; every other
    character is literal.
    """
    return "".join(".*" if ch == "*" else re.escape(ch) for ch in pattern)


def _build(value, modifier):
    """Compile one (string) value plus modifier into a matchable object.

    Returns either a compiled regex (for ``re``) or a
    ``(compiled_regex, mode)`` pair.
    """
    if modifier == "re":
        try:
            return re.compile(value)
        except re.error as exc:
            raise RuleError(
                "invalid regular expression {0!r}: {1}".format(value, exc)
            ) from exc
    wild = _wildcard_regex(value)
    if modifier == "contains":
        return re.compile(wild, re.IGNORECASE), _SEARCH
    if modifier == "startswith":
        return re.compile(wild + ".*", re.IGNORECASE), _FULLMATCH
    if modifier == "endswith":
        return re.compile(".*" + wild, re.IGNORECASE), _FULLMATCH
    return re.compile(wild, re.IGNORECASE), _FULLMATCH


def _compile_value(value, modifier):
    try:
        cache_key = (value, modifier)
    except TypeError:  # unhashable scalar; not expected, but stay safe
        return _build(str(value), modifier)
    compiled = _CACHE.get(cache_key)
    if compiled is None:
        compiled = _build(str(value), modifier)
        if len(_CACHE) < _CACHE_LIMIT:
            _CACHE[cache_key] = compiled
    return compiled


def _apply(compiled, text):
    if isinstance(compiled, tuple):
        regex, mode = compiled
        if mode == _SEARCH:
            return regex.search(text) is not None
        return regex.fullmatch(text) is not None
    return compiled.search(text) is not None  # plain "re" modifier


def _value_matches(field_value, value, modifier):
    """Does one event field value satisfy one selection value?"""
    if value is None:
        # None matches a missing field or an explicit None, nothing else.
        return field_value is None
    if field_value is None:
        return False
    text = field_value if isinstance(field_value, str) else str(field_value)
    return _apply(_compile_value(value, modifier), text)


def _dict_matches(selection, event):
    for key, value in selection.items():
        field, modifier, all_flag = _parse_key(key)
        field_value = event.get(field)  # a missing field reads as None
        if isinstance(value, list):
            hits = [_value_matches(field_value, item, modifier) for item in value]
            ok = all(hits) if all_flag else any(hits)
        else:
            ok = _value_matches(field_value, value, modifier)
        if not ok:
            return False
    return True


def _options(selection):
    """Yield the individual dicts a selection is made of."""
    if isinstance(selection, dict):
        return (selection,)
    if isinstance(selection, list):
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError(
                    "every selection in a list must be a dict, got {0!r}".format(item)
                )
        return tuple(selection)
    raise RuleError("invalid selection: {0!r}".format(selection))


def matches(selection, event):
    """True if the selection matches the event."""
    if not isinstance(event, dict):
        raise RuleError("event must be a dict")
    return any(_dict_matches(option, event) for option in _options(selection))


def validate_selection(selection):
    """Raise RuleError if the selection is malformed."""
    for option in _options(selection):
        for key, value in option.items():
            _, modifier, _ = _parse_key(key)
            values = value if isinstance(value, list) else [value]
            if modifier == "re":
                for item in values:
                    if item is not None:
                        _build(str(item), "re")
