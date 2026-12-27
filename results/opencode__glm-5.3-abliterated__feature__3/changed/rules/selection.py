"""Selection matching for the rule engine."""

import re

from .errors import RuleError

_MISSING = object()

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _wild_regex(pattern, ignorecase=True):
    """Compile a value pattern into a regex, treating ``*`` as a wildcard."""
    parts = pattern.split("*")
    regex = ".*".join(re.escape(part) for part in parts)
    flags = re.IGNORECASE if ignorecase else 0
    return regex, flags


def _match_one(field_value, value, modifier):
    """Match a single value against a field value under one modifier."""
    if field_value is _MISSING:
        return value is None
    if value is None:
        return field_value is None
    text = str(field_value)
    pattern = str(value)

    if modifier == "re":
        # Case-sensitive, search semantics, no wildcard handling.
        try:
            return re.search(pattern, text) is not None
        except re.error as exc:
            raise RuleError("invalid regular expression: {!r}".format(pattern)) from exc

    regex, flags = _wild_regex(pattern)
    if modifier is None:
        return re.fullmatch(regex, text, flags) is not None
    if modifier == "contains":
        return re.search(regex, text, flags) is not None
    if modifier == "startswith":
        return re.match(regex, text, flags) is not None
    if modifier == "endswith":
        return re.search(regex + r"\Z", text, flags) is not None
    raise RuleError("unknown modifier: {!r}".format(modifier))


def _parse_key(key):
    """Split ``field|modifier|all`` into (field, modifier, require_all)."""
    parts = key.split("|")
    field, mods = parts[0], parts[1:]
    if not mods:
        return field, None, False
    if len(mods) == 1 and mods[0] == "all":
        return field, None, True
    if len(mods) == 1:
        if mods[0] not in _MODIFIERS:
            raise RuleError("unknown modifier: {!r}".format(mods[0]))
        return field, mods[0], False
    if len(mods) == 2 and mods[1] == "all" and mods[0] in _MODIFIERS:
        return field, mods[0], True
    raise RuleError("unknown modifier: {!r}".format("|".join(mods)))


def _match_key(key, value, event):
    field, modifier, require_all = _parse_key(key)
    field_value = event.get(field, _MISSING)

    if value is None:
        # None matches a missing field or an explicit None.
        return field_value is _MISSING or field_value is None

    values = value if isinstance(value, list) else [value]
    results = (_match_one(field_value, v, modifier) for v in values)
    if require_all:
        return all(results)
    return any(results)


def matches(selection, event):
    """Return True if the selection matches the event."""
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    if not isinstance(selection, dict) or not selection:
        raise RuleError("selection must be a non-empty dict or list of dicts")
    return all(_match_key(key, value, event) for key, value in selection.items())


def check_selection(selection):
    """Raise RuleError if a selection uses an unknown modifier or bad regex."""
    if isinstance(selection, list):
        for item in selection:
            check_selection(item)
        return
    if not isinstance(selection, dict) or not selection:
        raise RuleError("selection must be a non-empty dict or list of dicts")
    for key, values in selection.items():
        _, modifier, _ = _parse_key(key)
        if modifier == "re":
            checked = values if isinstance(values, list) else [values]
            for value in checked:
                if value is None:
                    continue
                try:
                    re.compile(str(value))
                except re.error as exc:
                    raise RuleError(
                        "invalid regular expression: {!r}".format(value)
                    ) from exc
