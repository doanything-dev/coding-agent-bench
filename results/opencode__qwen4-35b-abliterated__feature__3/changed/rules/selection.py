import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def parse_key(key):
    """Split a selection key into (field, modifier, all_values).

    Valid forms: ``field``, ``field|modifier``, ``field|modifier|all`` and
    ``field|all``.  Raises RuleError for unknown modifiers or malformed keys.
    """
    parts = str(key).split("|")
    if len(parts) == 1:
        return parts[0], None, False
    if len(parts) == 2:
        if parts[1] == "all":
            return parts[0], None, True
        if parts[1] not in MODIFIERS:
            raise RuleError("unknown modifier: %s" % parts[1])
        return parts[0], parts[1], False
    if len(parts) == 3 and parts[2] == "all":
        if parts[1] not in MODIFIERS:
            raise RuleError("unknown modifier: %s" % parts[1])
        return parts[0], parts[1], True
    raise RuleError("invalid selection key: %s" % (key,))


def _value_regex(value, modifier):
    """Build a case-insensitive regex for a non-``re`` value.

    ``*`` matches any number of characters (including none); every other
    character is literal.
    """
    body = ".*".join(re.escape(part) for part in str(value).split("*"))
    if modifier is None:
        return re.compile(r"\A" + body + r"\Z", re.IGNORECASE)
    if modifier == "contains":
        return re.compile(body, re.IGNORECASE)
    if modifier == "startswith":
        return re.compile(r"\A" + body, re.IGNORECASE)
    if modifier == "endswith":
        return re.compile(body + r"\Z", re.IGNORECASE)
    raise RuleError("unknown modifier: %s" % modifier)


def _key_matches(key, value, event):
    field, modifier, all_values = parse_key(key)
    values = value if isinstance(value, list) else [value]
    present = field in event and event[field] is not None
    results = []
    for v in values:
        if v is None:
            results.append(not present)
        elif not present:
            results.append(False)
        elif modifier == "re":
            results.append(re.search(str(v), str(event[field])) is not None)
        else:
            results.append(_value_regex(v, modifier).search(str(event[field])) is not None)
    if all_values:
        return all(results)
    return any(results)


def matches(selection, event):
    """True if *selection* matches *event*.

    A selection is a dict of keys to values (all keys must match), or a list
    of selections (any of them must match).
    """
    if isinstance(selection, list):
        return any(matches(item, event) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError("invalid selection: %r" % (selection,))
    return all(_key_matches(key, value, event) for key, value in selection.items())


def validate_selection(selection):
    """Raise RuleError if the selection has an unknown modifier or a bad regex."""
    if isinstance(selection, list):
        for item in selection:
            validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("invalid selection: %r" % (selection,))
    for key, value in selection.items():
        _, modifier, _ = parse_key(key)
        values = value if isinstance(value, list) else [value]
        if modifier == "re":
            for v in values:
                try:
                    re.compile(str(v))
                except re.error:
                    raise RuleError("invalid regular expression: %s" % (v,))