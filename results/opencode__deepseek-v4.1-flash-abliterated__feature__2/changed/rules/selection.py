import re

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re"}
_MISSING = object()


def _split_key(key):
    if not isinstance(key, str):
        raise RuleError("invalid selection key")
    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]
    all_flag = False
    if rest and rest[-1] == "all":
        all_flag = True
        rest = rest[:-1]
    modifier = None
    if rest:
        if len(rest) > 1:
            raise RuleError("unknown modifier: %s" % "|".join(rest))
        modifier = rest[0]
        if modifier not in MODIFIERS:
            raise RuleError("unknown modifier: %s" % modifier)
    return field, modifier, all_flag


def _as_list(value):
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _compile_regex(value):
    try:
        return re.compile(str(value))
    except re.error as exc:
        raise RuleError("invalid regular expression: %s" % exc) from exc


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        return
    for key, value in selection.items():
        _field, modifier, _all = _split_key(key)
        if modifier == "re":
            for item in _as_list(value):
                if item is not None:
                    _compile_regex(item)


def _wildcard_regex(value, modifier):
    parts = []
    for ch in str(value):
        if ch == "*":
            parts.append(".*")
        else:
            parts.append(re.escape(ch))
    body = "".join(parts)
    flags = re.IGNORECASE | re.DOTALL
    if modifier is None:
        pattern = r"\A(?:" + body + r")\Z"
    elif modifier == "contains":
        pattern = body
    elif modifier == "startswith":
        pattern = r"\A(?:" + body + r")"
    elif modifier == "endswith":
        pattern = r"(?:" + body + r")\Z"
    else:  # pragma: no cover - guarded by _split_key/validate
        raise RuleError("unknown modifier: %s" % modifier)
    return re.compile(pattern, flags)


def _match_value(field, modifier, expected, event):
    actual = event.get(field, _MISSING)
    if expected is None:
        return actual is _MISSING or actual is None
    if actual is _MISSING or actual is None:
        return False
    text = str(actual)
    if modifier == "re":
        return _compile_regex(expected).search(text) is not None
    return _wildcard_regex(expected, modifier).search(text) is not None


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    if not isinstance(selection, dict):
        return False
    for key, value in selection.items():
        field, modifier, all_flag = _split_key(key)
        values = _as_list(value)
        if all_flag:
            if not all(_match_value(field, modifier, v, event) for v in values):
                return False
        else:
            if not any(_match_value(field, modifier, v, event) for v in values):
                return False
    return True
