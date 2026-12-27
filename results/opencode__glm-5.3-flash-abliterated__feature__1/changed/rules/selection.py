import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _split_key(key):
    """Split 'field|mod|all' into (field, modifier or None, all_flag)."""
    parts = key.split("|")
    all_flag = False
    if len(parts) > 1 and parts[-1] == "all":
        all_flag = True
        parts = parts[:-1]
    field = parts[0]
    mods = parts[1:]
    if len(mods) > 1:
        raise RuleError("unknown modifier in key: %r" % (key,))
    modifier = mods[0] if mods else None
    if modifier is not None and modifier not in _MODIFIERS:
        raise RuleError("unknown modifier: %r" % (modifier,))
    return field, modifier, all_flag


def _wildcard_regex(value):
    """Translate a wildcard value into a regex source string."""
    return ".*".join(re.escape(part) for part in value.split("*"))


def _value_matcher(modifier, value):
    """Return a predicate over the (stringified) event value, or None for None."""
    if value is None:
        return None
    if modifier == "re":
        if not isinstance(value, str):
            raise RuleError("invalid regular expression: %r" % (value,))
        try:
            rx = re.compile(value)
        except re.error as exc:
            raise RuleError("invalid regular expression: %r" % (value,)) from exc
        return lambda s: rx.search(s) is not None

    source = _wildcard_regex(value) if isinstance(value, str) else re.escape(str(value))
    lowered = source.lower()
    if modifier == "contains":
        f = re.compile(lowered)
        return lambda s: f.search(s.lower()) is not None
    if modifier == "startswith":
        f = re.compile(lowered)
        return lambda s: f.match(s.lower()) is not None
    if modifier == "endswith":
        f = re.compile(lowered + r"\Z")
        return lambda s: f.search(s.lower()) is not None
    f = re.compile(lowered + r"\Z")
    return lambda s: f.match(s.lower()) is not None


def _field_matches(key, value, event):
    field, modifier, all_flag = _split_key(key)
    present = field in event and event[field] is not None
    if not present:
        if value is None:
            return True
        if isinstance(value, list):
            if not value:
                return False
            if all_flag:
                return all(v is None for v in value)
            return any(v is None for v in value)
        return False

    event_str = str(event[field])

    if value is None:
        return False

    if isinstance(value, list):
        if not value:
            return False
        results = []
        for v in value:
            m = _value_matcher(modifier, v)
            results.append(m(event_str) if m else False)
        return all(results) if all_flag else any(results)

    m = _value_matcher(modifier, value)
    return m is not None and m(event_str)


def matches(selection, event):
    """Return True if the selection matches the event."""
    if isinstance(selection, list):
        return any(matches(sel, event) for sel in selection)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    return all(_field_matches(key, value, event) for key, value in selection.items())


def validate_selection_value(key, value):
    """Check modifiers and regular expressions of one selection key."""
    _, modifier, _ = _split_key(key)
    values = value if isinstance(value, list) else [value]
    if modifier == "re":
        for item in values:
            if item is not None and not isinstance(item, str):
                raise RuleError("invalid regular expression: %r" % (item,))
            if isinstance(item, str):
                try:
                    re.compile(item)
                except re.error as exc:
                    raise RuleError("invalid regular expression: %r" % (item,)) from exc
    else:
        for item in values:
            if item is not None:
                _value_matcher(modifier, item)
