"""Matching of a single selection (possibly a list of selections) against an event."""

import re

from .errors import RuleError

# Sentinel for "field is not present in the event".
MISSING = object()

_MODIFIERS = ("contains", "startswith", "endswith", "re")
_WILDCARD_FLAGS = re.IGNORECASE | re.DOTALL


def _parse_key(key):
    """Split ``field|modifier|all`` into (field, modifier, all_flag)."""
    if not isinstance(key, str):
        raise RuleError(f"invalid field name: {key!r}")
    parts = key.split("|")
    field, rest = parts[0], parts[1:]
    all_flag = False
    if rest and rest[-1] == "all":
        all_flag = True
        rest = rest[:-1]
    if len(rest) > 1 or (rest and rest[0] not in _MODIFIERS):
        raise RuleError(f"unknown modifier in field: {key!r}")
    modifier = rest[0] if rest else None
    return field, modifier, all_flag


def _compile_wildcard(modifier, value):
    """Compile a non-regex value into a full-match regex honouring ``*``."""
    text = str(value)
    if modifier == "contains":
        text = "*" + text + "*"
    elif modifier == "startswith":
        text = text + "*"
    elif modifier == "endswith":
        text = "*" + text
    pattern = ".*".join(re.escape(part) for part in text.split("*"))
    return re.compile(pattern, _WILDCARD_FLAGS)


def _compile_one(modifier, value):
    """Return a predicate over this field's value in the event (MISSING if absent)."""
    if value is None:
        return lambda ev: ev is MISSING or ev is None
    if modifier == "re":
        try:
            regex = re.compile(str(value))
        except re.error as exc:
            raise RuleError(f"invalid regular expression {value!r}: {exc}") from None
        return lambda ev: (
            ev is not MISSING and ev is not None and regex.search(str(ev)) is not None
        )
    regex = _compile_wildcard(modifier, value)
    return lambda ev: (
        ev is not MISSING and ev is not None and regex.fullmatch(str(ev)) is not None
    )


def _build_matcher(key, value):
    """Build a predicate over the whole event for one ``field|modifier`` key."""
    field, modifier, all_flag = _parse_key(key)
    if isinstance(value, (list, tuple)):
        predicates = [_compile_one(modifier, v) for v in value]
        combine = all if all_flag else any

        def matcher(event):
            return combine(p(event.get(field, MISSING)) for p in predicates)

        return matcher
    predicate = _compile_one(modifier, value)

    def matcher(event):
        return predicate(event.get(field, MISSING))

    return matcher


def build_selection(selection):
    """Validate a selection and return its compiled matchers.

    A selection is a dict, or a list of dicts; the result is a list with one
    list of matchers per dict.
    """
    if isinstance(selection, dict):
        selection = [selection]
    if not isinstance(selection, list):
        raise RuleError(f"invalid selection: {selection!r}")
    built = []
    for sub_selection in selection:
        if not isinstance(sub_selection, dict):
            raise RuleError(f"invalid selection: {sub_selection!r}")
        built.append([_build_matcher(key, value) for key, value in sub_selection.items()])
    return built


def selection_matches(built, event):
    """Return True if any of the compiled sub-selection dicts matches ``event``."""
    return any(all(matcher(event) for matcher in matchers) for matchers in built)
