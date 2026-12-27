import re
from functools import lru_cache

from .errors import RuleError


_MATCH_MODIFIERS = {"contains", "startswith", "endswith", "re"}
_ALL_MODIFIERS = _MATCH_MODIFIERS | {"all"}


def parse_key(key):
    """Return (field, modifier, require_all) for a selection key."""
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")
    parts = key.split("|")
    field = parts[0]
    modifier = None
    require_all = False
    for part in parts[1:]:
        if part not in _ALL_MODIFIERS:
            raise RuleError(f"unknown modifier: {part}")
        if part == "all":
            require_all = True
        else:
            if modifier is not None and modifier != part:
                raise RuleError("multiple modifiers on one selection key")
            modifier = part
    return field, modifier, require_all


@lru_cache(maxsize=None)
def _compile(value, modifier):
    if modifier == "re":
        try:
            return re.compile(value)
        except re.error as exc:
            raise RuleError(f"invalid regular expression: {value!r}") from exc

    # Translate the glob-like '*' into a regular expression. There is no
    # escape for '*', and every other character is literal.
    pattern = ".*".join(re.escape(part) for part in value.split("*"))
    flags = re.IGNORECASE | re.DOTALL
    if modifier == "contains":
        source = pattern
    elif modifier == "startswith":
        source = r"\A(?:" + pattern + ")"
    elif modifier == "endswith":
        source = "(?:" + pattern + r")\Z"
    else:
        source = r"\A(?:" + pattern + r")\Z"
    return re.compile(source, flags)


def _validate_value(value, modifier):
    if value is None:
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_value(item, modifier)
        return
    _compile(str(value), modifier)


def validate_selection(selection):
    """Validate modifiers and regular expressions in one selection."""
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    for key, value in selection.items():
        _field, modifier, _require_all = parse_key(key)
        _validate_value(value, modifier)


def _match_value(field, value, modifier, event):
    if value is None:
        return field not in event or event[field] is None
    if field not in event or event[field] is None:
        return False
    text = str(event[field])
    regex = _compile(str(value), modifier)
    if modifier == "re":
        return regex.search(text) is not None
    return regex.search(text) is not None


def matches(selection, event):
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")

    for key, value in selection.items():
        field, modifier, require_all = parse_key(key)
        if isinstance(value, (list, tuple)):
            results = (_match_value(field, item, modifier, event) for item in value)
            ok = all(results) if require_all else any(results)
        else:
            ok = _match_value(field, value, modifier, event)
        if not ok:
            return False
    return True
