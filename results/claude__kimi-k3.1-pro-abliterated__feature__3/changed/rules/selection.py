import re

from .errors import RuleError


_MISSING = object()
_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _compile_value(value, modifier):
    # None is special for every modifier, rather than being the string "None".
    if value is None:
        return modifier, None

    value = str(value)
    if modifier == "re":
        try:
            pattern = re.compile(value)
        except re.error as exc:
            raise RuleError(f"invalid regular expression: {exc}") from exc
        return modifier, pattern

    # All non-regex characters are literal; only '*' has special meaning.
    expression = re.escape(value.casefold()).replace(r"\*", ".*")
    if modifier == "endswith":
        expression += r"\Z"
    try:
        pattern = re.compile(expression)
    except re.error as exc:  # Defensive: escaping should make this impossible.
        raise RuleError(f"invalid match pattern: {exc}") from exc
    return modifier, pattern


def _compile_field(key, values):
    if not isinstance(key, str):
        raise RuleError("selection field names must be strings")

    parts = key.split("|")
    if len(parts) == 1:
        field, modifier, match_all = parts[0], "equals", False
    elif len(parts) == 2 and parts[1] == "all":
        field, modifier, match_all = parts[0], "equals", True
    elif len(parts) == 2 and parts[1] in _MODIFIERS:
        field, modifier, match_all = parts[0], parts[1], False
    elif (
        len(parts) == 3
        and parts[1] in _MODIFIERS
        and parts[2] == "all"
    ):
        field, modifier, match_all = parts[0], parts[1], True
    else:
        raise RuleError(f"unknown modifier in selection key: {key}")

    if not isinstance(values, list):
        values = [values]
    tests = tuple(_compile_value(value, modifier) for value in values)
    return field, match_all, tests


def compile_selection(selection):
    """Compile a selection into alternatives of ANDed field tests."""
    alternatives = selection if isinstance(selection, list) else [selection]
    compiled = []
    for alternative in alternatives:
        if not isinstance(alternative, dict):
            raise RuleError("a selection must be a dict or a list of dicts")
        compiled.append(
            tuple(_compile_field(key, values) for key, values in alternative.items())
        )
    return tuple(compiled)


def _value_matches(compiled, actual):
    modifier, pattern = compiled
    if actual is _MISSING or actual is None:
        return pattern is None
    if pattern is None:
        return False

    text = str(actual)
    if modifier != "re":
        text = text.casefold()
    if modifier == "equals":
        return pattern.fullmatch(text) is not None
    if modifier == "contains":
        return pattern.search(text) is not None
    if modifier == "startswith":
        return pattern.match(text) is not None
    if modifier in ("endswith", "re"):
        return pattern.search(text) is not None
    return False  # All modifiers are checked while compiling.


def matches_compiled(compiled, event):
    for alternative in compiled:
        alternative_matches = True
        for field, match_all, tests in alternative:
            actual = event.get(field, _MISSING)
            if match_all:
                field_matches = all(_value_matches(test, actual) for test in tests)
            else:
                field_matches = any(_value_matches(test, actual) for test in tests)
            if not field_matches:
                alternative_matches = False
                break
        if alternative_matches:
            return True
    return False


def matches(selection, event):
    return matches_compiled(compile_selection(selection), event)
