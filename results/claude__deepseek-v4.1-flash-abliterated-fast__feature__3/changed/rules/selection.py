"""Selection parsing, validation and matching."""

import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def parse_key(key):
    """Parse a selection key into (field, modifier, all_values)."""
    if not isinstance(key, str):
        raise RuleError(f"invalid selection key: {key!r}")

    parts = key.split("|")
    field = parts[0]
    all_values = False
    modifiers = []

    for token in parts[1:]:
        if token == "all":
            all_values = True
        elif token in MODIFIERS:
            modifiers.append(token)
        else:
            raise RuleError(f"unknown modifier: {token!r} in {key!r}")

    if len(modifiers) > 1:
        raise RuleError(f"multiple modifiers in selection key: {key!r}")

    modifier = modifiers[0] if modifiers else None
    return field, modifier, all_values


def _wildcard_regex(value):
    """Translate a non-re value into a regex where '*' matches any text."""
    escaped_parts = [re.escape(part) for part in value.split("*")]
    return ".*".join(escaped_parts)


def _compile_value(value, modifier):
    if value is None:
        return ("none", None)

    text = str(value)

    if modifier == "re":
        try:
            compiled = re.compile(text)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {text!r}: {exc}") from exc
        return ("re", compiled)

    pattern = _wildcard_regex(text)
    flags = re.IGNORECASE | re.DOTALL
    try:
        if modifier is None:
            return ("eq", re.compile(pattern, flags))
        if modifier == "contains":
            return ("contains", re.compile(pattern, flags))
        if modifier == "startswith":
            return ("startswith", re.compile(pattern, flags))
        if modifier == "endswith":
            return ("endswith", re.compile(f"(?:{pattern})\\Z", flags))
    except re.error as exc:  # pragma: no cover - escaped patterns are valid
        raise RuleError(f"invalid pattern {text!r}: {exc}") from exc

    raise RuleError(f"unknown modifier: {modifier!r}")


def compile_selection(selection):
    """Compile a selection (dict or list of dicts) for repeated matching."""
    if isinstance(selection, dict):
        clauses = [selection]
    elif isinstance(selection, list):
        clauses = selection
    else:
        raise RuleError("selection must be a mapping or a list of mappings")

    compiled_clauses = []
    for clause in clauses:
        if not isinstance(clause, dict):
            raise RuleError("selection clause must be a mapping")

        entries = []
        for key, raw_values in clause.items():
            field, modifier, all_values = parse_key(key)
            if isinstance(raw_values, list):
                values = raw_values
            else:
                values = [raw_values]
            matchers = [_compile_value(value, modifier) for value in values]
            entries.append((field, all_values, matchers))
        compiled_clauses.append(entries)

    return compiled_clauses


def _matcher_matches(matcher, present, actual):
    kind, regex = matcher

    if kind == "none":
        return (not present) or actual is None

    if not present or actual is None:
        return False

    text = str(actual)

    if kind == "eq":
        return regex.fullmatch(text) is not None
    if kind == "contains":
        return regex.search(text) is not None
    if kind == "startswith":
        return regex.match(text) is not None
    if kind == "endswith":
        return regex.search(text) is not None
    # kind == "re"
    return regex.search(text) is not None


def _clause_matches(entries, event):
    for field, all_values, matchers in entries:
        present = field in event
        actual = event.get(field)
        if all_values:
            if not all(_matcher_matches(m, present, actual) for m in matchers):
                return False
        else:
            if not any(_matcher_matches(m, present, actual) for m in matchers):
                return False
    return True


def matches(selection, event):
    """Match a raw or compiled selection against an event."""
    if isinstance(selection, list) and selection and isinstance(selection[0], list):
        compiled_clauses = selection
    elif isinstance(selection, list) and not selection:
        compiled_clauses = []
    else:
        compiled_clauses = compile_selection(selection)

    # An empty compiled selection (from an empty dict or empty list) never
    # matches via the loop below for an empty list of clauses.
    if not compiled_clauses:
        return False

    return any(_clause_matches(entries, event) for entries in compiled_clauses)


def matches_compiled(compiled_clauses, event):
    return any(_clause_matches(entries, event) for entries in compiled_clauses)
