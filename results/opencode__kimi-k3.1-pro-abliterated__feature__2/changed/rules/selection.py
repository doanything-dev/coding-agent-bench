import re

from .errors import RuleError


_MISSING = object()
_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _parts(key):
    parts = key.split("|")
    field = parts[0]
    modifiers = parts[1:]
    require_all = False
    modifier = None

    if modifiers and modifiers[-1] == "all":
        require_all = True
        modifiers = modifiers[:-1]
    if len(modifiers) > 1 or (modifiers and modifiers[0] not in _MODIFIERS):
        raise RuleError("unknown modifier in selection key: " + key)
    if modifiers:
        modifier = modifiers[0]
    return field, modifier, require_all


def validate_selection(selection):
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")

    for key, values in selection.items():
        _, modifier, _ = _parts(key)
        if modifier == "re":
            candidates = values if isinstance(values, list) else [values]
            for value in candidates:
                if value is not None:
                    try:
                        re.compile(str(value))
                    except re.error as exc:
                        raise RuleError("invalid regular expression: " + str(exc)) from exc


def _wildcard_match(value, actual, modifier):
    # Everything except '*' is literal. DOTALL makes '*' include newlines too.
    pattern = re.escape(value).replace(r"\*", ".*")
    if modifier == "contains":
        pattern = ".*" + pattern + ".*"
    elif modifier == "endswith":
        pattern = ".*" + pattern
    elif modifier == "startswith":
        pattern = pattern + ".*"
    else:
        # fullmatch supplies the anchors for plain equality.
        pass
    return re.fullmatch(pattern, actual, flags=re.DOTALL) is not None


def _value_matches(field, modifier, value, event):
    actual = event.get(field, _MISSING)
    if value is None:
        return actual is _MISSING or actual is None
    if actual is _MISSING:
        return False

    actual = str(actual)
    value = str(value)
    if modifier == "re":
        return re.search(value, actual) is not None
    return _wildcard_match(value.casefold(), actual.casefold(), modifier)


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)

    for key, values in selection.items():
        field, modifier, require_all = _parts(key)
        candidates = values if isinstance(values, list) else [values]
        checks = (_value_matches(field, modifier, value, event) for value in candidates)
        field_match = all(checks) if require_all else any(checks)
        if not field_match:
            return False
    return True
