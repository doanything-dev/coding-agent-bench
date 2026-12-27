"""Selection matching: `field|modifier` keys against flat event dicts.

A compiled selection is a callable taking an event and returning a bool.
"""
import re

from .errors import RuleError

_MODIFIERS = frozenset(("contains", "startswith", "endswith", "re"))


def _text(value):
    return value if isinstance(value, str) else str(value)


def _compile_matcher(value, modifier):
    """Return a callable taking the field's text (never None) and returning a bool."""
    text = _text(value)
    if modifier == "re":
        try:
            rx = re.compile(text)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {text!r}: {exc}") from None
        return lambda field: rx.search(field) is not None

    # Every other modifier is a literal comparison that is case-insensitive and
    # in which `*` stands for any run of characters.
    pattern = ".*".join(re.escape(part) for part in text.split("*"))
    if modifier == "startswith":
        pattern += ".*"
    elif modifier == "endswith":
        pattern = ".*" + pattern
    elif modifier == "contains":
        pattern = ".*" + pattern + ".*"
    rx = re.compile(r"\A" + pattern + r"\Z", re.IGNORECASE | re.DOTALL)
    return lambda field: rx.search(field) is not None


def _compile_key(key, value):
    if not isinstance(key, str):
        raise RuleError(f"selection keys must be strings, got {key!r}")
    parts = key.split("|")
    field, modifiers = parts[0], parts[1:]
    for modifier in modifiers:
        if modifier != "all" and modifier not in _MODIFIERS:
            raise RuleError(f"unknown modifier {modifier!r} in {key!r}")
    matchers_spec = {m for m in modifiers if m != "all"}
    if len(matchers_spec) > 1:
        raise RuleError(f"conflicting modifiers in {key!r}")
    modifier = next(iter(matchers_spec)) if matchers_spec else None

    values = value if isinstance(value, list) else [value]
    matchers = [None if v is None else _compile_matcher(v, modifier) for v in values]

    def predicate(event):
        present = field in event and event[field] is not None
        field_text = _text(event[field]) if present else None

        def check(matcher):
            if matcher is None:
                return not present
            return present and matcher(field_text)

        if "all" in modifiers:
            return all(check(matcher) for matcher in matchers)
        return any(check(matcher) for matcher in matchers)

    return predicate


def compile_selection(selection):
    """Compile a selection (a dict, or a list of dicts) into an event predicate."""
    if isinstance(selection, list):
        members = [compile_selection(member) for member in selection]
        return lambda event: any(member(event) for member in members)
    if not isinstance(selection, dict):
        raise RuleError(f"selection must be a dict or a list of dicts, got {selection!r}")
    predicates = [_compile_key(key, value) for key, value in selection.items()]
    return lambda event: all(predicate(event) for predicate in predicates)
