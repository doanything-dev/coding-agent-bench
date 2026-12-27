"""Selection matching (SPEC.md sections "Selections" and parts of "Conditions")."""

import re
from functools import lru_cache

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def parse_key(key):
    """Split a selection key into ``(field, modifier, all_values)``.

    Accepted forms: ``field``, ``field|modifier``, ``field|all``,
    ``field|modifier|all``.  Raises RuleError for unknown modifiers or a
    malformed key.
    """
    if not isinstance(key, str):
        raise RuleError(f"selection key must be a string, got {key!r}")
    parts = key.split("|")
    field = parts[0]
    if len(parts) == 1:
        modifier, all_values = None, False
    elif len(parts) == 2:
        if parts[1] == "all":
            modifier, all_values = None, True
        elif parts[1] in MODIFIERS:
            modifier, all_values = parts[1], False
        else:
            raise RuleError(f"unknown modifier {parts[1]!r} in selection key {key!r}")
    elif len(parts) == 3:
        modifier = parts[1]
        if modifier not in MODIFIERS:
            raise RuleError(f"unknown modifier {modifier!r} in selection key {key!r}")
        if parts[2] != "all":
            raise RuleError(f"invalid selection key {key!r}")
        all_values = True
    else:
        raise RuleError(f"invalid selection key {key!r}")
    return field, modifier, all_values


def check_regex(value):
    """Raise RuleError if ``value`` is not a valid regular expression."""
    try:
        re.compile(str(value))
    except re.error as exc:
        raise RuleError(f"invalid regular expression {value!r}: {exc}") from exc


def validate_selection(selection):
    """Raise RuleError if the selection is structurally invalid."""
    if isinstance(selection, dict):
        _validate_dict(selection)
    elif isinstance(selection, list):
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError("selection list items must be dicts")
            _validate_dict(item)
    else:
        raise RuleError("selection must be a dict or a list of dicts")


def _validate_dict(selection):
    for key, value in selection.items():
        _, modifier, _ = parse_key(key)
        values = value if isinstance(value, list) else [value]
        if modifier == "re":
            for v in values:
                if v is not None:
                    check_regex(v)


@lru_cache(maxsize=None)
def _compiled(value_str, modifier):
    """Compile the regex for a (non-``None``) value under a modifier."""
    if modifier == "re":
        try:
            return re.compile(value_str)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {value_str!r}: {exc}") from exc
    # Escape everything literally, then turn '*' into a wildcard.
    pattern = re.escape(value_str).replace(re.escape("*"), ".*")
    if modifier == "endswith":
        pattern += r"\Z"
    return re.compile(pattern, re.IGNORECASE)


def _single_match(field_value, value, modifier):
    if value is None:
        # None matches when the field is missing or is None in the event.
        return field_value is None
    if field_value is None:
        # A missing (or None) field matches nothing else.
        return False
    text = str(field_value)
    pattern = _compiled(str(value), modifier)
    if modifier is None:
        return pattern.fullmatch(text) is not None
    if modifier == "startswith":
        return pattern.match(text) is not None
    # Plain equality is handled above; contains/endswith/re use search.
    return pattern.search(text) is not None


def matches(selection, event):
    """Return True if ``selection`` matches ``event``."""
    if isinstance(selection, dict):
        return _matches_dict(selection, event)
    if isinstance(selection, list):
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError("selection list items must be dicts")
        return any(_matches_dict(item, event) for item in selection)
    raise RuleError("selection must be a dict or a list of dicts")


def _matches_dict(selection, event):
    for key, value in selection.items():
        field, modifier, all_values = parse_key(key)
        field_value = event[field] if field in event else None
        values = value if isinstance(value, list) else [value]
        if all_values:
            ok = all(_single_match(field_value, v, modifier) for v in values)
        else:
            ok = any(_single_match(field_value, v, modifier) for v in values)
        if not ok:
            return False
    return True