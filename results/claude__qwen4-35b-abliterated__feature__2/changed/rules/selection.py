import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def _parse_key(key):
    """Parse a selection key into (field, modifier, all_flag).

    Valid shapes: ``field``, ``field|modifier``, ``field|modifier|all``,
    ``field|all``.
    """
    if not isinstance(key, str):
        raise RuleError("invalid selection key: %r" % (key,))
    parts = key.split("|")
    if len(parts) == 1:
        return parts[0], None, False
    if len(parts) == 2:
        if parts[1] == "all":
            return parts[0], None, True
        if parts[1] in MODIFIERS:
            return parts[0], parts[1], False
        raise RuleError("unknown modifier: %r" % parts[1])
    if len(parts) == 3:
        if parts[1] not in MODIFIERS:
            raise RuleError("unknown modifier: %r" % parts[1])
        if parts[2] != "all":
            raise RuleError("invalid selection key: %r" % key)
        return parts[0], parts[1], True
    raise RuleError("invalid selection key: %r" % key)


def _is_scalar(value):
    return value is None or isinstance(value, (str, int, float, bool))


def _validate_values(value):
    if isinstance(value, list):
        for v in value:
            if not _is_scalar(v):
                raise RuleError("invalid selection value: %r" % (v,))
    elif not _is_scalar(value):
        raise RuleError("invalid selection value: %r" % (value,))


def validate_selection(selection):
    """Raise RuleError if the selection structure is invalid."""
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts: %r"
                        % (selection,))
    for key, value in selection.items():
        field, modifier, _ = _parse_key(key)
        _validate_values(value)
        if modifier == "re":
            values = value if isinstance(value, list) else [value]
            for v in values:
                if v is None:
                    continue
                try:
                    re.compile(str(v))
                except re.error as exc:
                    raise RuleError("invalid regular expression: %s" % exc)


def _glob_to_regex(pattern):
    parts = pattern.split("*")
    return ".*".join(re.escape(p) for p in parts)


def _value_matches(present, field_value, value, modifier):
    """Check one (possibly None-valued) rule value against the event field."""
    if value is None:
        # None matches when the field is missing or is None.
        return not present or field_value is None
    if not present or field_value is None:
        # A missing field matches nothing else.
        return False
    s = str(field_value)
    if modifier == "re":
        return re.compile(str(value)).search(s) is not None
    glob = _glob_to_regex(str(value))
    if modifier is None:
        return re.fullmatch(glob, s, re.IGNORECASE) is not None
    if modifier == "contains":
        return re.search(glob, s, re.IGNORECASE) is not None
    if modifier == "startswith":
        return re.match(glob, s, re.IGNORECASE) is not None
    # endswith: the glob must match a suffix of the field.
    return re.search(glob + r"\Z", s, re.IGNORECASE) is not None


def _field_matches(event, field, value, modifier, all_flag):
    present = field in event
    field_value = event.get(field)
    if isinstance(value, list):
        checks = (_value_matches(present, field_value, v, modifier)
                  for v in value)
        return all(checks) if all_flag else any(checks)
    return _value_matches(present, field_value, value, modifier)


def matches(selection, event):
    """Check whether a selection (dict or list of dicts) matches an event."""
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    for key, value in selection.items():
        field, modifier, all_flag = _parse_key(key)
        if not _field_matches(event, field, value, modifier, all_flag):
            return False
    return True