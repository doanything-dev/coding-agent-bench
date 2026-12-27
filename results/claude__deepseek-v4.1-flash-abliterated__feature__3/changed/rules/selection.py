"""Selection (field/modifier/value) matching."""

import re

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re"}
_FLAGS = re.IGNORECASE | re.DOTALL


def parse_key(key):
    """Split a selection key into (field, modifier, all_flag)."""
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError("missing field name in selection key")
    modifier = None
    all_flag = False
    for part in parts[1:]:
        if part == "all":
            if all_flag:
                raise RuleError("duplicate 'all' modifier")
            all_flag = True
        elif part in MODIFIERS:
            if modifier is not None:
                raise RuleError("duplicate modifier")
            modifier = part
        else:
            raise RuleError("unknown modifier: %s" % part)
    return field, modifier, all_flag


def _wildcard_pattern(text):
    """Translate a literal string with '*' wildcards into a regex."""
    return ".*".join(re.escape(part) for part in text.split("*"))


def _validate_value(value, modifier):
    if value is None:
        return
    if modifier == "re":
        try:
            re.compile(str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression: %s" % exc)


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            if not isinstance(item, dict):
                raise RuleError("selection list entries must be dicts")
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, value in selection.items():
        _, modifier, _ = parse_key(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            _validate_value(item, modifier)


def _match_value(field_value, value, modifier):
    # None matches only when the field is missing (or None in the event).
    if value is None:
        return field_value is None
    if field_value is None:
        return False

    text = str(field_value)
    raw = str(value)

    if modifier == "re":
        return re.search(raw, text) is not None

    pattern = _wildcard_pattern(raw)
    if modifier is None:
        return re.fullmatch(pattern, text, _FLAGS) is not None
    if modifier == "contains":
        return re.search(pattern, text, _FLAGS) is not None
    if modifier == "startswith":
        return re.match(pattern, text, _FLAGS) is not None
    if modifier == "endswith":
        return re.search("(?:%s)\\Z" % pattern, text, _FLAGS) is not None
    raise RuleError("unknown modifier: %s" % modifier)


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")

    for key, value in selection.items():
        field, modifier, all_flag = parse_key(key)
        field_value = event.get(field)
        values = value if isinstance(value, list) else [value]
        results = (
            _match_value(field_value, item, modifier) for item in values
        )
        if all_flag:
            if not all(results):
                return False
        else:
            if not any(results):
                return False
    return True
