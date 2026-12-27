"""Selection matching.

A selection is a dict of ``field``, ``field|modifier`` or
``field|modifier|all`` keys mapped to a value or a list of values, or a
list of such dicts.  See SPEC.md items 1-6.
"""

import re
from functools import lru_cache

from .errors import RuleError

MODIFIERS = frozenset({"contains", "startswith", "endswith", "re"})

_IGNORECASE = re.IGNORECASE | re.DOTALL  # for wildcard-expanded values


@lru_cache(maxsize=1024)
def _cached_compile(pattern, flags):
    return re.compile(pattern, flags)


def _compile(pattern, flags):
    try:
        return _cached_compile(pattern, flags)
    except re.error as exc:
        raise RuleError("invalid regular expression %r: %s" % (pattern, exc)) from None


def _wildcard_pattern(value):
    """Expand ``*`` to ``.*``; everything else is literal."""
    return "".join(".*" if ch == "*" else re.escape(ch) for ch in value)


def _to_str(value):
    return value if isinstance(value, str) else str(value)


def _parse_key(key):
    """Split ``field|modifier|all`` into ``(field, modifier, all_flag)``."""
    if not isinstance(key, str):
        raise RuleError("invalid selection key %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError("empty field name in selection key %r" % (key,))
    modifier = None
    all_flag = False
    for part in parts[1:]:
        if part == "all":
            if all_flag:
                raise RuleError("duplicate 'all' in selection key %r" % (key,))
            all_flag = True
        elif part in MODIFIERS:
            if modifier is not None:
                raise RuleError("multiple modifiers in selection key %r" % (key,))
            modifier = part
        else:
            raise RuleError("unknown modifier %r in selection key %r" % (part, key))
    return field, modifier, all_flag


def _match_one(event_value, rule_value, modifier):
    """Match a single rule value against a present, non-None event value."""
    if rule_value is None:
        return False
    hay = _to_str(event_value)
    needle = _to_str(rule_value)
    if modifier == "re":
        # Case-sensitive, search semantics, no wildcard expansion.
        return _compile(needle, 0).search(hay) is not None
    pattern = _wildcard_pattern(needle)
    if modifier is None:
        return _compile(pattern, _IGNORECASE).fullmatch(hay) is not None
    if modifier == "contains":
        return _compile(pattern, _IGNORECASE).search(hay) is not None
    if modifier == "startswith":
        return _compile(pattern, _IGNORECASE).match(hay) is not None
    # endswith: the value must end with something matching the pattern
    return _compile(pattern + r"\Z", _IGNORECASE).search(hay) is not None


def _match_field(field, modifier, all_flag, value, event):
    event_value = event.get(field)
    if event_value is None:
        # A missing (or None) field matches only the value None.
        if value is None:
            return True
        if isinstance(value, list):
            if all_flag:
                return all(item is None for item in value)
            return any(item is None for item in value)
        return False
    if value is None:
        return False
    if isinstance(value, list):
        if all_flag:
            return all(_match_one(event_value, item, modifier) for item in value)
        return any(_match_one(event_value, item, modifier) for item in value)
    return _match_one(event_value, value, modifier)


def _match_variant(variant, event):
    return all(
        _match_field(field, modifier, all_flag, value, event)
        for field, modifier, all_flag, value in variant
    )


def compile_selection(selection):
    """Validate a selection and return a compiled, matchable form."""
    if isinstance(selection, dict):
        variants = [selection]
    elif isinstance(selection, list):
        variants = list(selection)
    else:
        raise RuleError("a selection must be a dict or a list of dicts")
    compiled = []
    for variant in variants:
        if not isinstance(variant, dict):
            raise RuleError("a selection must be a dict or a list of dicts")
        fields = []
        for key, value in variant.items():
            field, modifier, all_flag = _parse_key(key)
            if modifier == "re":
                values = value if isinstance(value, list) else [value]
                for item in values:
                    if item is not None:
                        _compile(_to_str(item), 0)
            fields.append((field, modifier, all_flag, value))
        compiled.append(tuple(fields))
    return tuple(compiled)


def compiled_matches(compiled, event):
    """Match a compiled selection (see :func:`compile_selection`)."""
    return any(_match_variant(variant, event) for variant in compiled)


def matches(selection, event):
    """Match an uncompiled selection against an event."""
    return compiled_matches(compile_selection(selection), event)
