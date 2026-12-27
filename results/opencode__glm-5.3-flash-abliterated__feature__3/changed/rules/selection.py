"""Selection matching: fields, modifiers, wildcards, None handling."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

_regex_cache = {}


def parse_field(key):
    """Split `field|modifier|all` into (field, modifier, all_flag)."""
    parts = key.split("|")
    field = parts[0]
    mods = parts[1:]
    all_flag = False
    if mods and mods[-1] == "all":
        all_flag = True
        mods = mods[:-1]
    modifier = None
    for mod in mods:
        if mod not in MODIFIERS:
            raise RuleError("unknown modifier: %r" % mod)
        if modifier is not None:
            raise RuleError("too many modifiers for field %r" % field)
        modifier = mod
    return field, modifier, all_flag


def _wildcard_regex(text):
    """Translate a value with `*` wildcards into a regex fragment."""
    return "".join(".*" if ch == "*" else re.escape(ch) for ch in text)


def _compiled(value):
    """Compile a raw `re` modifier value, with a small cache."""
    try:
        return _regex_cache[value]
    except KeyError:
        pass
    except TypeError:
        return re.compile(value)
    pattern = re.compile(value)
    _regex_cache[value] = pattern
    return pattern


def _match_one(present, field_value, modifier, raw_value):
    """Match one rule value against one event field."""
    if raw_value is None:
        # None matches a missing field or an explicit None.
        return (not present) or field_value is None
    if not present or field_value is None:
        # A missing field matches nothing else.
        return False
    text = str(field_value)
    if modifier == "re":
        return _compiled(raw_value).search(text) is not None
    regex = _wildcard_regex(str(raw_value))
    if modifier == "contains":
        return re.search(regex, text, re.IGNORECASE) is not None
    if modifier == "startswith":
        return re.match(regex, text, re.IGNORECASE) is not None
    if modifier == "endswith":
        return re.search(regex + r"\Z", text, re.IGNORECASE) is not None
    # Plain equality (wildcards allowed), case-insensitive.
    return re.fullmatch(regex, text, re.IGNORECASE) is not None


def _check_value(key, value):
    """Validate a rule value (used by validate()); raises RuleError."""
    if value is None:
        return
    if isinstance(value, list):
        for item in value:
            _check_value(key, item)
        return
    if not isinstance(value, (str, int)):
        raise RuleError("invalid value for field %r: %r" % (key, value))
    if isinstance(value, str) and key.endswith("|re"):
        try:
            re.compile(value)
        except re.error as exc:
            raise RuleError("invalid regular expression %r: %s" % (value, exc))


def _validate_selection(selection):
    if isinstance(selection, list):
        for sub in selection:
            _validate_selection(sub)
        return
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    for key, value in selection.items():
        parse_field(key)
        _check_value(key, value)


def matches(selection, event):
    """Evaluate one selection against an event."""
    if isinstance(selection, list):
        return any(matches(sub, event) for sub in selection)
    for key, value in selection.items():
        field, modifier, all_flag = parse_field(key)
        present = field in event
        field_value = event.get(field)
        if isinstance(value, list):
            results = (
                _match_one(present, field_value, modifier, item)
                for item in value
            )
            ok = all(results) if all_flag else any(results)
        else:
            ok = _match_one(present, field_value, modifier, value)
        if not ok:
            return False
    return True
