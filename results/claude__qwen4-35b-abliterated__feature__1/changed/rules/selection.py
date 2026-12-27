"""Selection parsing and matching (SPEC.md rules 1-6)."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def glob_to_regex(text):
    """Translate a value where only ``*`` is special; everything else is literal."""
    return ".*".join(re.escape(part) for part in text.split("*"))


def _parse_key(key):
    """Split a selection key into ``(field, modifier, all_flag)``."""
    if not isinstance(key, str):
        raise RuleError(f"invalid selection key: {key!r}")
    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]
    all_flag = False
    if rest and rest[-1] == "all":
        all_flag = True
        rest = rest[:-1]
    if len(rest) > 1:
        raise RuleError(f"invalid selection key: {key!r}")
    if rest and rest[0] not in MODIFIERS:
        raise RuleError(f"unknown modifier: {rest[0]!r}")
    modifier = rest[0] if rest else None
    return field, modifier, all_flag


def _check_value(value):
    # The spec allows string or integer values only.
    if value is None or isinstance(value, str):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        return
    raise RuleError(f"invalid selection value: {value!r}")


def _compile_value(value, modifier):
    if value is None:
        return ("none", None)
    text = str(value)
    if modifier == "re":
        try:
            return ("re", re.compile(text))
        except re.error as exc:
            raise RuleError(f"invalid regular expression {text!r}: {exc}") from exc
    pattern = glob_to_regex(text)
    if modifier is None:
        return ("eq", re.compile(pattern, re.IGNORECASE))
    if modifier == "contains":
        return ("contains", re.compile(pattern, re.IGNORECASE))
    if modifier == "startswith":
        return ("startswith", re.compile(pattern, re.IGNORECASE))
    if modifier == "endswith":
        return ("endswith", re.compile(pattern + r"\Z", re.IGNORECASE))
    raise AssertionError(f"unhandled modifier: {modifier!r}")


def _value_matches(compiled, present, raw):
    kind, rx = compiled
    if kind == "none":
        return not present or raw is None
    if not present or raw is None:
        return False
    text = str(raw)
    if kind == "eq":
        return rx.fullmatch(text) is not None
    if kind == "startswith":
        return rx.match(text) is not None
    # endswith, contains and re all use search semantics
    return rx.search(text) is not None


def compile_selection(selection):
    """Compile a selection (dict, or list of dicts) for repeated matching."""
    if isinstance(selection, dict):
        keys = []
        for key, value in selection.items():
            field, modifier, all_flag = _parse_key(key)
            values = value if isinstance(value, (list, tuple)) else [value]
            for item in values:
                _check_value(item)
            keys.append((field, all_flag, [_compile_value(v, modifier) for v in values]))
        return ("dict", keys)
    if isinstance(selection, (list, tuple)):
        if not selection:
            raise RuleError("invalid selection: empty list")
        items = []
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError(
                    f"invalid selection: list items must be dicts, got {item!r}"
                )
            items.append(compile_selection(item))
        return ("list", items)
    raise RuleError(f"invalid selection: {selection!r}")


def selection_matches(compiled, event):
    kind, data = compiled
    if kind == "list":
        return any(selection_matches(item, event) for item in data)
    for field, all_flag, values in data:
        present = field in event
        raw = event.get(field)
        results = [_value_matches(v, present, raw) for v in values]
        if all_flag:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


def matches(selection, event):
    """Backwards-compatible helper: match a raw selection against an event."""
    return selection_matches(compile_selection(selection), event)