"""Selection matching for the rule engine.

A selection is either a dict of ``field`` / ``field|modifier`` /
``field|modifier|all`` keys to values, or a list of such dicts (OR of the
dicts).  All keys of a dict must match (AND); a list of values for one key
matches if any value matches (OR), or, with ``|all``, if every value matches.
"""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")

# Cache of compiled wildcard patterns: (pattern, modifier) -> compiled regex.
_regex_cache = {}


def _body(pattern):
    """Regex body for a pattern, with ``*`` wildcards turned into ``.*``."""
    return re.escape(pattern).replace(r"\*", ".*")


def _compile(pattern, modifier):
    """Compile a value (with ``*`` wildcards) into a regex for a modifier.

    ``re`` values are handled elsewhere (no wildcards, case-sensitive).
    Matching is case-insensitive and everything is compared as strings.
    """
    key = (pattern, modifier)
    regex = _regex_cache.get(key)
    if regex is None:
        body = _body(pattern)
        if modifier is None:
            regex = re.compile(r"(?:%s)" % body, re.IGNORECASE | re.DOTALL)
        elif modifier == "contains":
            regex = re.compile(r"(?:.*%s.*)" % body, re.IGNORECASE | re.DOTALL)
        elif modifier == "startswith":
            regex = re.compile(r"(?:%s.*)" % body, re.IGNORECASE | re.DOTALL)
        elif modifier == "endswith":
            regex = re.compile(r"(?:.*%s)" % body, re.IGNORECASE | re.DOTALL)
        else:  # pragma: no cover - parse_key rejects anything else
            raise RuleError("unknown modifier %r" % modifier)
        _regex_cache[key] = regex
    return regex


def _match_one(event_value, value, modifier):
    """Match a single event value against a single selector value."""
    # None matches a missing or None field only.
    if value is None:
        return event_value is None
    if event_value is None:
        return False

    text = str(event_value)
    if modifier == "re":
        # Case-sensitive, search semantics, no wildcard handling.
        return re.search(value, text) is not None

    regex = _compile(str(value), modifier)
    return regex.fullmatch(text) is not None


def parse_key(key):
    """Split ``field|modifier|all`` into (field, modifier, all_flag)."""
    parts = key.split("|")
    field = parts[0]
    all_flag = False
    modifier = None
    for part in parts[1:]:
        if part == "all":
            if all_flag:
                raise RuleError("duplicate 'all' modifier in field %r" % key)
            all_flag = True
        elif part in MODIFIERS:
            if modifier is not None:
                raise RuleError("multiple modifiers in field %r" % key)
            modifier = part
        else:
            raise RuleError("unknown modifier %r in field %r" % (part, key))
    return field, modifier, all_flag


def _match_key(key, value, event):
    field, modifier, all_flag = parse_key(key)
    event_value = event.get(field)

    if isinstance(value, list):
        if not value:
            return False
        results = [_match_one(event_value, v, modifier) for v in value]
        return all(results) if all_flag else any(results)
    return _match_one(event_value, value, modifier)


def match_dict_selection(selection, event):
    """Match one dict-style selection against an event."""
    return all(_match_key(key, value, event) for key, value in selection.items())


def matches(selection, event):
    """Match a selection (dict, or list of dicts) against an event."""
    if isinstance(selection, list):
        return any(match_dict_selection(sub, event) for sub in selection)
    return match_dict_selection(selection, event)
