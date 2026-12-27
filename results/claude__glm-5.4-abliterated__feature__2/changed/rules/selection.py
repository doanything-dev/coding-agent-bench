"""Compiling and evaluating selections (see SPEC.md, rules 1-6)."""
import re

from .errors import RuleError

_MODIFIERS = frozenset({"contains", "startswith", "endswith", "re"})
_LIST_TYPES = (list, tuple)


def _parse_key(key):
    """Split ``field|modifier|all`` into its parts, rejecting unknown modifiers."""
    if not isinstance(key, str):
        raise RuleError(f"selection key {key!r} is not a string")
    parts = key.split("|")
    field, modifier, every = parts[0], None, False
    for part in parts[1:]:
        if part == "all":
            every = True
        elif part not in _MODIFIERS:
            raise RuleError(f"unknown modifier {part!r} in {key!r}")
        elif modifier is not None:
            raise RuleError(f"two modifiers in {key!r}")
        else:
            modifier = part
    return field, modifier, every


def _missing(field):
    return lambda event: event.get(field) is None


def _regex(field, pattern):
    try:
        regex = re.compile(pattern if isinstance(pattern, str) else str(pattern))
    except re.error as exc:
        raise RuleError(f"invalid regular expression {pattern!r}: {exc}") from None
    # Rule 6: a field that is missing (or None) matches nothing but None.
    return lambda event: (
        event.get(field) is not None
        and regex.search(str(event[field])) is not None
    )


def _wildcard(field, modifier, value):
    """Build a test for a non-regex value, in which ``*`` matches any characters.

    The pattern is split at its stars into literal chunks that must occur in
    order. Anchoring the first chunk at the start and/or the last one at the
    end gives the equality, startswith, endswith and contains variants. Chunks
    are located greedily with str.find, which is optimal for literals in order
    and never backtracks, however many stars the pattern contains.
    """
    chunks = tuple(chunk.lower() for chunk in str(value).split("*"))
    anchor_start = modifier in (None, "startswith")
    anchor_end = modifier in (None, "endswith")

    def test(event):
        value = event.get(field)
        if value is None:
            return False
        text = str(value).lower()
        position = 0
        middle = chunks
        if anchor_start:
            first = middle[0]
            if not text.startswith(first):
                return False
            middle = middle[1:]
            position = len(first)
        start = None
        if anchor_end and middle:
            last = middle[-1]
            start = len(text) - len(last)
            middle = middle[:-1]
        for chunk in middle:
            found = text.find(chunk, position)
            if found < 0:
                return False
            position = found + len(chunk)
        if start is not None:
            # The remaining chunks fit before the last one, which ends exactly here.
            return position <= start and text.startswith(last, start)
        # Nothing is anchored at the end: anything may follow the last chunk.
        return not anchor_end or position == len(text)

    return test


def _compile_value(field, modifier, value):
    if value is None:
        return _missing(field)
    if modifier == "re":
        return _regex(field, value)
    return _wildcard(field, modifier, value)


def compile_selection(selection):
    """Return ``test(event) -> bool`` for one selection (a dict, or a list of them)."""
    if isinstance(selection, _LIST_TYPES):
        if not selection:
            raise RuleError("empty selection list")
        tests = [compile_selection(part) for part in selection]
        return lambda event: any(test(event) for test in tests)

    if not isinstance(selection, dict):
        raise RuleError(f"selection {selection!r} is not a mapping")

    tests = []
    for key, value in selection.items():
        field, modifier, every = _parse_key(key)
        values = value if isinstance(value, _LIST_TYPES) else [value]
        tests_one = [_compile_value(field, modifier, v) for v in values]
        combine = all if every else any
        tests.append(lambda event: combine(t(event) for t in tests_one))
    return lambda event: all(test(event) for test in tests)
