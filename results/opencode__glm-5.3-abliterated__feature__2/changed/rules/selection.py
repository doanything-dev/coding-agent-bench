import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _parse_key(key):
    if not isinstance(key, str):
        raise RuleError("invalid selection key")
    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]
    modifier = None
    require_all = False
    if not rest:
        return field, modifier, require_all
    if rest[0] == "all":
        if len(rest) != 1:
            raise RuleError("unknown modifier")
        return field, modifier, True
    if rest[0] not in _MODIFIERS:
        raise RuleError("unknown modifier: %s" % rest[0])
    modifier = rest[0]
    if len(rest) == 2 and rest[1] == "all":
        return field, modifier, True
    if len(rest) != 1:
        raise RuleError("unknown modifier")
    return field, modifier, require_all


def _glob_to_regex(pattern):
    return ".*".join(re.escape(part) for part in pattern.split("*"))


def _validate_value(modifier, value):
    if value is None:
        return
    if modifier == "re":
        try:
            re.compile(str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression: %s" % exc) from exc


def validate_selection(selection):
    if isinstance(selection, list):
        for part in selection:
            validate_selection(part)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts")
    for key, expected in selection.items():
        _, modifier, _ = _parse_key(key)
        values = expected if isinstance(expected, list) else [expected]
        for value in values:
            _validate_value(modifier, value)


def _match_value(value, expected, modifier):
    if expected is None:
        # Handled by caller (needs event presence information).
        return True
    if modifier == "re":
        return re.search(str(expected), value) is not None
    regex = _glob_to_regex(str(expected))
    if modifier is None:
        return re.fullmatch(regex, value, re.IGNORECASE) is not None
    if modifier == "contains":
        return re.search(regex, value, re.IGNORECASE) is not None
    if modifier == "startswith":
        return re.search(r"\A(?:" + regex + r")", value, re.IGNORECASE) is not None
    if modifier == "endswith":
        return re.search(r"(?:" + regex + r")\Z", value, re.IGNORECASE) is not None
    raise RuleError("unknown modifier: %s" % modifier)


def _field_matches(key, expected, event):
    field, modifier, require_all = _parse_key(key)
    present = field in event
    event_value = event.get(field)

    def one(val):
        if val is None:
            return (not present) or event_value is None
        if (not present) or event_value is None:
            return False
        return _match_value(str(event_value), val, modifier)

    values = expected if isinstance(expected, list) else [expected]
    if require_all:
        return all(one(v) for v in values)
    return any(one(v) for v in values)


def _matches_dict(selection, event):
    return all(_field_matches(key, expected, event) for key, expected in selection.items())


def matches(selection, event):
    if isinstance(selection, list):
        return any(_matches_dict(part, event) for part in selection)
    if isinstance(selection, dict):
        return _matches_dict(selection, event)
    raise RuleError("selection must be a dict or list of dicts")
