"""Selection matching.

A selection is a dict mapping ``field``, ``field|modifier`` or
``field|modifier|all`` to a value (or list of values), or a list of such
dicts.  See SPEC.md for the exact semantics.
"""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

# Values are compared case-insensitively (except with `re`) and `*` is a
# wildcard, so patterns are turned into regular expressions.  DOTALL makes
# `*` match newlines as well.
_FLAGS = re.IGNORECASE | re.DOTALL


def _wildcard_pattern(value):
    """Translate a literal value with `*` wildcards into a regex source."""
    return "".join(".*" if ch == "*" else re.escape(ch) for ch in str(value))


def _compile_value(value, modifier):
    """Build a predicate ``(present, text) -> bool`` for one rule value."""
    if modifier == "re":
        try:
            rx = re.compile(value)
        except (re.error, TypeError) as exc:
            raise RuleError("invalid regular expression %r: %s" % (value, exc)) from exc
        return lambda present, text: present and rx.search(text) is not None

    source = _wildcard_pattern(value)
    try:
        if modifier == "contains":
            rx = re.compile(source, _FLAGS)
            return lambda present, text: present and rx.search(text) is not None
        if modifier == "startswith":
            rx = re.compile(source, _FLAGS)
            return lambda present, text: present and rx.match(text) is not None
        if modifier == "endswith":
            rx = re.compile(source + r"\Z", _FLAGS)
            return lambda present, text: present and rx.search(text) is not None
        rx = re.compile(source + r"\Z", _FLAGS)
        return lambda present, text: present and rx.match(text) is not None
    except re.error as exc:  # pragma: no cover - patterns are escaped
        raise RuleError("invalid value %r: %s" % (value, exc)) from exc


def _null_matcher(present, text):
    """The value None matches a missing or None field."""
    return not present


class Selection:
    """A compiled selection."""

    __slots__ = ("_groups",)

    def __init__(self, groups):
        self._groups = groups

    def matches(self, event):
        return any(group.matches(event) for group in self._groups)


class _Group:
    """A single dict of field criteria; all criteria must match (AND)."""

    __slots__ = ("_criteria",)

    def __init__(self, criteria):
        self._criteria = criteria

    def matches(self, event):
        return all(criterion(event) for criterion in self._criteria)


def _parse_key(key):
    """Split ``field|modifier|all`` into its parts."""
    parts = key.split("|")
    modifier = None
    require_all = False
    for part in parts[1:]:
        if part == "all":
            require_all = True
        elif part in MODIFIERS:
            if modifier is not None and modifier != part:
                raise RuleError("conflicting modifiers in %r" % (key,))
            modifier = part
        else:
            raise RuleError("unknown modifier %r in %r" % (part, key))
    return parts[0], modifier, require_all


def _criterion(key, value):
    field, modifier, require_all = _parse_key(key)
    values = value if isinstance(value, list) else [value]
    matchers = []
    for item in values:
        if item is None:
            matchers.append(_null_matcher)
        else:
            matchers.append(_compile_value(item, modifier))
    combine = all if require_all else any

    def criterion(event, _field=field, _matchers=matchers, _combine=combine):
        present = _field in event and event[_field] is not None
        text = str(event[_field]) if present else None
        return _combine(m(present, text) for m in _matchers)

    return criterion


def compile_selection(selection):
    """Compile a selection (dict or list of dicts) into a ``Selection``."""
    if isinstance(selection, list):
        groups = selection
    elif isinstance(selection, dict):
        groups = [selection]
    else:
        raise RuleError("selection must be a dict or a list of dicts")
    if not all(isinstance(group, dict) for group in groups):
        raise RuleError("selection must be a dict or a list of dicts")
    return Selection([_Group([_criterion(k, v) for k, v in group.items()]) for group in groups])


def matches(selection, event):
    """Match a single (uncompiled) selection against an event."""
    return compile_selection(selection).matches(event)
