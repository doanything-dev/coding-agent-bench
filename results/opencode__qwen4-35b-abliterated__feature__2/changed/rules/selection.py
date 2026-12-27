import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def parse_key(key):
    """Split a selection key into ``(field, modifier, all_flag)``.

    Raises ``RuleError`` for a malformed key or an unknown modifier.
    """
    if not isinstance(key, str) or not key:
        raise RuleError(f"invalid selection key: {key!r}")
    parts = key.split("|")
    field, rest = parts[0], parts[1:]
    if not field:
        raise RuleError(f"invalid selection key: {key!r}")
    modifier = None
    all_flag = False
    for part in rest:
        if part == "all":
            if all_flag:
                raise RuleError(f"invalid selection key: {key!r}")
            all_flag = True
        elif part in MODIFIERS:
            if modifier is not None:
                raise RuleError(f"invalid selection key: {key!r}")
            modifier = part
        else:
            raise RuleError(f"unknown modifier: {part!r}")
    return field, modifier, all_flag


def _wildcard_regex(pattern):
    """Translate a wildcard pattern (``*`` = any run of chars) into a regex.

    Every character except ``*`` is literal; there is no escape for ``*``.
    """
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _scalar_matches(event, field, value, modifier):
    present = field in event
    ev = event.get(field)
    # The value None matches when the field is missing or is None.
    if value is None:
        return not present or ev is None
    # A missing (or None) field matches nothing else.
    if not present or ev is None:
        return False
    ev_str = str(ev)
    val_str = str(value)
    if modifier == "re":
        # Case-sensitive, search semantics (not anchored), no wildcards.
        return re.search(val_str, ev_str) is not None
    rx = _wildcard_regex(val_str)
    if modifier == "contains":
        return re.search(rx, ev_str, re.IGNORECASE) is not None
    if modifier == "startswith":
        return re.match(rx, ev_str, re.IGNORECASE) is not None
    if modifier == "endswith":
        return re.search(rx + r"\Z", ev_str, re.IGNORECASE) is not None
    # No modifier: equality (full match), case-insensitive, wildcards allowed.
    return re.fullmatch(rx, ev_str, re.IGNORECASE) is not None


def _key_matches(event, key, value):
    field, modifier, all_flag = parse_key(key)
    values = value if isinstance(value, list) else [value]
    results = [_scalar_matches(event, field, v, modifier) for v in values]
    # A list matches if any value matches (OR); with |all every value must.
    return all(results) if all_flag else any(results)


def _validate_selection_dict(selection):
    for key, value in selection.items():
        _, modifier, _ = parse_key(key)
        values = value if isinstance(value, list) else [value]
        if modifier == "re":
            for v in values:
                if v is None:
                    continue
                try:
                    re.compile(str(v))
                except re.error as exc:
                    raise RuleError(f"invalid regular expression: {v!r}") from exc


def validate_selection(selection):
    if isinstance(selection, list):
        if not all(isinstance(sub, dict) for sub in selection):
            raise RuleError(f"invalid selection: {selection!r}")
        for sub in selection:
            _validate_selection_dict(sub)
    elif isinstance(selection, dict):
        _validate_selection_dict(selection)
    else:
        raise RuleError(f"invalid selection: {selection!r}")


def selection_matches(selection, event):
    """A selection is a dict of keys (all must match) or a list of dicts
    (any must match)."""
    if isinstance(selection, list):
        return any(
            selection_matches(sub, event)
            for sub in selection
            if isinstance(sub, dict)
        )
    return all(_key_matches(event, key, value) for key, value in selection.items())
