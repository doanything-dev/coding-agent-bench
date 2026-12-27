"""Selection matching: field/modifier keys, wildcards and lists of values."""

import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _parse_key(key):
    """Split ``field|modifier|all`` into (field, modifier, all)."""
    parts = key.split("|")
    field, rest = parts[0], parts[1:]
    modifier = None
    match_all = False
    if rest and rest[0] in _MODIFIERS:
        modifier = rest[0]
        rest = rest[1:]
    if rest and rest[0] == "all":
        match_all = True
        rest = rest[1:]
    if rest:
        raise RuleError(f"unknown modifier {rest[0]!r} in {key!r}")
    return field, modifier, match_all


def _glob(value):
    """Regex for a wildcard pattern: ``*`` is a run of any characters."""
    return ".*".join(re.escape(part) for part in value.split("*"))


def _compile_value(value, modifier, key):
    """Return a predicate over the event field's text (None if missing)."""
    if value is None:
        return lambda text: text is None
    if not isinstance(value, str):
        value = str(value)

    if modifier == "re":
        try:
            regex = re.compile(value)
        except re.error as exc:
            raise RuleError(f"invalid regular expression in {key!r}: {exc}") from exc
        return lambda text: text is not None and regex.search(text) is not None

    try:
        pattern = _glob(value)
        if modifier is None:
            regex = re.compile(pattern, re.IGNORECASE | re.DOTALL)
        elif modifier == "startswith":
            regex = re.compile(pattern + ".*", re.IGNORECASE | re.DOTALL)
        elif modifier == "endswith":
            regex = re.compile(".*" + pattern, re.IGNORECASE | re.DOTALL)
        else:  # contains
            regex = re.compile(".*" + pattern + ".*", re.IGNORECASE | re.DOTALL)
    except re.error as exc:  # pragma: no cover - escaped patterns cannot fail
        raise RuleError(f"invalid pattern in {key!r}: {exc}") from exc
    return lambda text: text is not None and regex.fullmatch(text) is not None


def _field_text(event, field):
    """The field as text, or None when it is missing or None."""
    if field not in event:
        return None
    value = event[field]
    if value is None:
        return None
    return value if isinstance(value, str) else str(value)


def compile_selection(selection):
    """Turn a selection (dict or list of dicts) into a predicate on events."""
    if isinstance(selection, list):
        alternatives = [compile_selection(s) for s in selection]
        return lambda event: any(s(event) for s in alternatives)
    if not isinstance(selection, dict):
        raise RuleError("a selection must be a dict or a list of dicts")

    criteria = []
    for key, value in selection.items():
        field, modifier, match_all = _parse_key(key)
        values = value if isinstance(value, list) else [value]
        predicates = [_compile_value(v, modifier, key) for v in values]
        combine = all if match_all else any
        criteria.append(
            lambda event, f=field, ps=predicates, c=combine: c(
                p(_field_text(event, f)) for p in ps
            )
        )
    return lambda event: all(c(event) for c in criteria)


def matches(selection, event):
    """Convenience wrapper: match a single uncompiled selection."""
    return compile_selection(selection)(event)
