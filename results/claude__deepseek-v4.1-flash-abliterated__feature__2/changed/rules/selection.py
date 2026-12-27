"""Selection matching for detection rules."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def parse_key(key):
    """Split a selection key into (field, modifier, all_flag)."""
    if not isinstance(key, str):
        raise RuleError("invalid selection key: %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]
    all_flag = False
    if rest and rest[-1] == "all":
        all_flag = True
        rest = rest[:-1]
    if len(rest) > 1:
        raise RuleError("invalid modifiers in selection key: %r" % (key,))
    modifier = rest[0] if rest else None
    if modifier is not None and modifier not in MODIFIERS:
        raise RuleError("unknown modifier: %r" % (modifier,))
    return field, modifier, all_flag


def _wildcard_pattern(value):
    """Build a regex source where '*' matches any run of characters."""
    return ".*".join(re.escape(part) for part in value.split("*"))


def _compile_one(field, modifier, value):
    """Compile a single (field, modifier, value) check into a predicate."""
    if value is None:
        def matches_none(event):
            return field not in event or event.get(field) is None
        return matches_none

    if modifier == "re":
        pattern = str(value)
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            raise RuleError("invalid regular expression %r: %s" % (pattern, exc))

        def matches_re(event, _regex=regex):
            if field not in event or event.get(field) is None:
                return False
            return _regex.search(str(event[field])) is not None
        return matches_re

    lowered = str(value).lower()
    flags = re.DOTALL

    if modifier == "startswith":
        regex = re.compile(_wildcard_pattern(lowered), flags)

        def matches_startswith(event, _regex=regex):
            if field not in event or event.get(field) is None:
                return False
            return _regex.match(str(event[field]).lower()) is not None
        return matches_startswith

    if modifier == "endswith":
        regex = re.compile(_wildcard_pattern(lowered) + r"\Z", flags)

        def matches_endswith(event, _regex=regex):
            if field not in event or event.get(field) is None:
                return False
            return _regex.search(str(event[field]).lower()) is not None
        return matches_endswith

    if modifier == "contains":
        regex = re.compile(_wildcard_pattern(lowered), flags)

        def matches_contains(event, _regex=regex):
            if field not in event or event.get(field) is None:
                return False
            return _regex.search(str(event[field]).lower()) is not None
        return matches_contains

    # Plain equality (with wildcard support).
    regex = re.compile(_wildcard_pattern(lowered), flags)

    def matches_equal(event, _regex=regex):
        if field not in event or event.get(field) is None:
            return False
        return _regex.fullmatch(str(event[field]).lower()) is not None
    return matches_equal


def compile_selection(selection):
    """Compile a selection (dict or list of dicts) into a predicate."""
    if isinstance(selection, list):
        matchers = [compile_selection(item) for item in selection]
        return lambda event: any(fn(event) for fn in matchers)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or list of dicts: %r" % (selection,))

    checks = []
    for key, raw_value in selection.items():
        field, modifier, all_flag = parse_key(key)
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        preds = [_compile_one(field, modifier, v) for v in values]
        if all_flag:
            checks.append(lambda event, _p=preds: all(fn(event) for fn in _p))
        else:
            checks.append(lambda event, _p=preds: any(fn(event) for fn in _p))
    return lambda event: all(check(event) for check in checks)


def matches(selection, event):
    """Return True if event matches the given selection."""
    return compile_selection(selection)(event)
