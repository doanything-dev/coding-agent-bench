"""Selection matching (SPEC items 1-6).

A selection is a dict of ``field``, ``field|modifier`` or ``field|modifier|all``
keys mapping to a value or a list of values, or a list of such dicts. All keys
of a dict must match; a list of dicts matches if any of its dicts matches.
"""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

# Everything but `re` is case-insensitive; `*` may match newlines too.
_FLAGS = re.IGNORECASE | re.DOTALL


def _to_text(value):
    """Values are compared as strings, so 22 matches "22". None stays None."""
    if value is None or isinstance(value, str):
        return value
    return str(value)


def _parse_key(key):
    """Split "field|modifier|all" into (field, modifier, wants_all)."""
    parts = key.split("|")
    field, modifiers = parts[0], parts[1:]
    if not field:
        raise RuleError(f"empty field name in selection key {key!r}")
    modifier = None
    wants_all = False
    for mod in modifiers:
        if mod == "all":
            if wants_all:
                raise RuleError(f"duplicate '|all' in selection key {key!r}")
            wants_all = True
        elif mod in MODIFIERS:
            if modifier is not None:
                raise RuleError(f"too many modifiers in selection key {key!r}")
            modifier = mod
        else:
            raise RuleError(f"unknown modifier {mod!r} in selection key {key!r}")
    return field, modifier, wants_all


def _wildcard_body(pattern):
    """Translate a `*` wildcard to regex: everything else is literal."""
    return "".join(".*" if ch == "*" else re.escape(ch) for ch in pattern)


def _single_checker(modifier, value):
    """Return f(field_text) -> bool for one pattern value.

    `field_text` is the event value as a string, or None when the field is
    missing or None in the event.
    """
    if value is None:
        return lambda text: text is None
    pattern = _to_text(value)
    if modifier == "re":
        # Case-sensitive, search semantics, no wildcard translation.
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {value!r}: {exc}") from exc
        return lambda text: text is not None and rx.search(text) is not None
    body = _wildcard_body(pattern)
    if modifier == "startswith":
        rx = re.compile(body, _FLAGS)
        return lambda text: text is not None and rx.match(text) is not None
    if modifier in ("contains",):
        rx = re.compile(body, _FLAGS)
        return lambda text: text is not None and rx.search(text) is not None
    # Equality uses fullmatch; endswith is anchored at the end only.
    if modifier is None:
        rx = re.compile(body, _FLAGS)
        return lambda text: text is not None and rx.fullmatch(text) is not None
    rx = re.compile(body + r"\Z", _FLAGS)
    return lambda text: text is not None and rx.search(text) is not None


def _freeze(value):
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise RuleError(f"selection key {key!r} is not a string")
            items.append((key, _freeze(item)))
        return ("d", tuple(sorted(items)))
    if isinstance(value, list):
        return ("l", tuple(_freeze(item) for item in value))
    if value is None or isinstance(value, (str, int, float, bool)):
        return ("s", value)
    raise RuleError(f"invalid selection value {value!r}")


def _compile(frozen):
    kind, body = frozen
    if kind == "l":
        subs = [_compile(item) for item in body]
        return lambda event: any(sub(event) for sub in subs)
    if kind != "d":
        raise RuleError(f"invalid selection {frozen!r}")
    checks = []
    for key, value_frozen in body:
        field, modifier, wants_all = _parse_key(key)
        if value_frozen[0] == "l":
            values = list(value_frozen[1])
        elif value_frozen[0] == "s":
            values = [value_frozen]
        else:
            raise RuleError(f"invalid value for field {key!r}")
        checkers = [_single_checker(modifier, value[1]) for value in values]
        if wants_all:

            def check(event, field=field, checkers=checkers):
                text = _to_text(event.get(field))
                return all(checker(text) for checker in checkers)

        else:

            def check(event, field=field, checkers=checkers):
                text = _to_text(event.get(field))
                return any(checker(text) for checker in checkers)

        checks.append(check)
    return lambda event: all(check(event) for check in checks)


def compile_selection(selection):
    """Compile a selection into a predicate over events."""
    return _compile(_freeze(selection))


def matches(selection, event):
    """Whether one selection matches one event."""
    return compile_selection(selection)(event)
