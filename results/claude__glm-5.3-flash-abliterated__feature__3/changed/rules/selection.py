"""Matching of a single selection (field/modifier expressions) against events.

A selection is either a dict of ``field``, ``field|modifier`` or
``field|modifier|all`` keys to a value or a list of values, or a list of
such dicts (matching if any of them matches).
"""

import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _to_text(value):
    """Event values and pattern values are compared as strings."""
    return value if isinstance(value, str) else str(value)


def _wildcard_regex(pattern):
    """Translate a wildcard pattern into a regex: ``*`` matches anything."""
    return "".join(".*" if char == "*" else re.escape(char) for char in pattern)


def _compile_pattern(pattern, modifier):
    """Compile one pattern value into a predicate over the field text."""
    if modifier == "re":
        # ``re`` is case-sensitive, uses search semantics and keeps ``*``
        # as a regex quantifier.
        try:
            regex = re.compile(_to_text(pattern))
        except re.error as exc:
            raise RuleError("invalid regular expression: %s" % (exc,))
        return lambda text: regex.search(text) is not None

    flags = re.IGNORECASE | re.DOTALL
    regex = re.compile(_wildcard_regex(_to_text(pattern)), flags)
    if modifier is None:
        return lambda text: regex.fullmatch(text) is not None
    if modifier == "contains":
        return lambda text: regex.search(text) is not None
    if modifier == "startswith":
        return lambda text: regex.match(text) is not None
    if modifier == "endswith":
        end_regex = re.compile(
            _wildcard_regex(_to_text(pattern)) + r"\Z", flags
        )
        return lambda text: end_regex.search(text) is not None
    raise RuleError("unknown modifier: %s" % (modifier,))  # pragma: no cover


class _FieldMatch:
    """One ``field|modifiers`` key of a selection."""

    __slots__ = ("field", "use_all", "matchers")

    def __init__(self, field, use_all, matchers):
        self.field = field
        self.use_all = use_all
        # Each entry is either None (the pattern value None) or a predicate
        # over the field text.
        self.matchers = matchers

    def matches(self, event):
        present = self.field in event and event[self.field] is not None
        if not present:
            # The value None matches a missing (or None) field; a missing
            # field matches nothing else.
            wanted = [matcher is None for matcher in self.matchers]
        else:
            text = _to_text(event[self.field])
            wanted = [
                False if matcher is None else matcher(text)
                for matcher in self.matchers
            ]
        return all(wanted) if self.use_all else any(wanted)


def _compile_field(key, value):
    if not isinstance(key, str):
        raise RuleError("selection key must be a string: %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    modifier = None
    use_all = False
    for part in parts[1:]:
        if part == "all":
            if use_all:
                raise RuleError("duplicate modifier: all")
            use_all = True
        elif part in _MODIFIERS:
            if modifier is not None:
                raise RuleError("too many modifiers for field: %s" % (key,))
            modifier = part
        else:
            raise RuleError("unknown modifier: %s" % (part,))

    values = value if isinstance(value, list) else [value]
    matchers = [
        None if item is None else _compile_pattern(item, modifier)
        for item in values
    ]
    return _FieldMatch(field, use_all, matchers)


def compile_selection(selection):
    """Compile a selection into a predicate over events.

    Raises RuleError for invalid selections (unknown modifiers, invalid
    regular expressions, wrong types).
    """
    if isinstance(selection, list):
        alternatives = [compile_selection(item) for item in selection]
        return lambda event: any(alternative(event) for alternative in alternatives)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    fields = [_compile_field(key, value) for key, value in selection.items()]
    return lambda event: all(field.matches(event) for field in fields)
