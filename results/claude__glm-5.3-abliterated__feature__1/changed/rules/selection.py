"""Selection matching.

A selection is a dict of ``field``, ``field|modifier`` or
``field|modifier|all`` keys mapped to a value or a list of values.  All
keys must match (AND); a list of values matches if any of them matches
(OR), or, with ``|all``, if every one of them matches.  A selection may
also be a list of such dicts, which matches if any of them matches.
"""

import re

from .errors import RuleError

__all__ = ["MODIFIERS", "compile_selection", "matches"]

#: Sentinel for "the field is not present in the event".
_MISSING = object()

MODIFIERS = ("contains", "startswith", "endswith", "re", "all")

# Matching is case-insensitive for everything except `re`; DOTALL so that
# the ``*`` wildcard also crosses newlines.
_FLAGS = re.IGNORECASE | re.DOTALL


def _to_str(value):
    """Values and event fields are compared as strings."""
    return value if isinstance(value, str) else str(value)


def _glob_to_regex(value):
    """Turn a value with ``*`` wildcards into an equivalent regex."""
    parts = []
    for char in _to_str(value):
        if char == "*":
            parts.append(".*")
        else:
            parts.append(re.escape(char))
    return "".join(parts)


def _scalar_matcher(modifier, value):
    """Return a callable mapping an event field to a boolean.

    The callable receives either ``_MISSING``, ``None`` or the raw field
    value.  ``None`` as the selection value matches a missing field or a
    field that is ``None``; a missing field matches nothing else.
    """
    if value is None:
        return lambda actual: actual is _MISSING or actual is None

    if modifier == "re":
        # Case-sensitive, search semantics (not anchored), no wildcards.
        try:
            regex = re.compile(_to_str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression: {!r}".format(value)) from exc
        return lambda actual: actual is not _MISSING and regex.search(_to_str(actual)) is not None

    pattern = _glob_to_regex(value)
    if modifier == "contains":
        regex = re.compile(pattern, _FLAGS)
        check = regex.search
    elif modifier == "startswith":
        regex = re.compile(pattern, _FLAGS)
        check = regex.match
    elif modifier == "endswith":
        regex = re.compile(pattern + r"\Z", _FLAGS)
        check = regex.search
    else:
        regex = re.compile(pattern, _FLAGS)
        check = regex.fullmatch
    return lambda actual: actual is not _MISSING and check(_to_str(actual)) is not None


def _parse_key(key):
    """Split ``field|modifier|all`` into (field, modifier, wants_all)."""
    parts = _to_str(key).split("|")
    field, modifiers = parts[0], parts[1:]
    modifier = None
    wants_all = False
    for mod in modifiers:
        if mod == "all":
            if wants_all:
                raise RuleError("duplicate modifier 'all' in {!r}".format(key))
            wants_all = True
        elif mod in MODIFIERS:
            if modifier is not None:
                raise RuleError("duplicate modifier {!r} in {!r}".format(mod, key))
            modifier = mod
        else:
            raise RuleError("unknown modifier {!r} in {!r}".format(mod, key))
    return field, modifier, wants_all


class _FieldTest:
    """One ``field|modifiers`` entry of a selection alternative."""

    __slots__ = ("_field", "_matchers", "_wants_all")

    def __init__(self, key, value):
        field, modifier, wants_all = _parse_key(key)
        self._field = field
        self._wants_all = wants_all
        values = value if isinstance(value, (list, tuple)) else [value]
        self._matchers = [_scalar_matcher(modifier, item) for item in values]

    def matches(self, event):
        if isinstance(event, dict):
            actual = event.get(self._field, _MISSING)
        else:
            actual = _MISSING
        if self._wants_all:
            return all(matcher(actual) for matcher in self._matchers)
        return any(matcher(actual) for matcher in self._matchers)


class _Selection:
    """A compiled selection: a list of ANDed alternatives, ORed together."""

    __slots__ = ("_alternatives",)

    def __init__(self, alternatives):
        self._alternatives = alternatives

    def matches(self, event):
        return any(
            all(test.matches(event) for test in alternative)
            for alternative in self._alternatives
        )


def compile_selection(spec):
    """Compile a selection, raising :class:`RuleError` if it is invalid."""
    if isinstance(spec, dict):
        alternatives = [spec]
    elif isinstance(spec, list):
        alternatives = spec
    else:
        raise RuleError("selection must be a dict or a list of dicts")
    compiled = []
    for alternative in alternatives:
        if not isinstance(alternative, dict):
            raise RuleError("selection must be a dict or a list of dicts")
        compiled.append([_FieldTest(key, value) for key, value in alternative.items()])
    return _Selection(compiled)


def matches(selection, event):
    """Convenience helper: compile ``selection`` and match it against ``event``."""
    return compile_selection(selection).matches(event)
