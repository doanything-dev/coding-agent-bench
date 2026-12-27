import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def _glob_to_regex(pattern):
    """Translate a value containing '*' wildcards into a regular expression.

    '*' matches any number of characters (including none); every other
    character is literal and there is no escape character.
    """
    return ".*".join(re.escape(part) for part in pattern.split("*"))


def _parse_key(key):
    if not isinstance(key, str):
        raise RuleError(f"invalid selection key: {key!r}")
    parts = key.split("|")
    field = parts[0]
    if len(parts) == 1:
        return field, None, False
    if len(parts) == 2:
        second = parts[1]
        if second == "all":
            return field, None, True
        if second in MODIFIERS:
            return field, second, False
        raise RuleError(f"unknown modifier: {second}")
    if len(parts) == 3:
        modifier, flag = parts[1], parts[2]
        if modifier not in MODIFIERS:
            raise RuleError(f"unknown modifier: {modifier}")
        if flag != "all":
            raise RuleError(f"unknown modifier: {flag}")
        return field, modifier, True
    raise RuleError(f"unknown modifier in key: {key}")


def _compile_value(value, modifier):
    """Compile one expected value into a matcher callable.

    The returned callable takes (present, field_value).
    """
    if value is None:
        return lambda present, field_value: (not present) or field_value is None

    text = str(value)
    if modifier == "re":
        try:
            pattern = re.compile(text)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {text!r}: {exc}") from exc
        return lambda present, field_value: (
            present
            and field_value is not None
            and pattern.search(str(field_value)) is not None
        )

    flags = re.IGNORECASE | re.DOTALL
    glob = _glob_to_regex(text)
    if modifier is None:
        try:
            pattern = re.compile(glob, flags)
        except re.error as exc:
            raise RuleError(f"invalid pattern {text!r}: {exc}") from exc
        return lambda present, field_value: (
            present
            and field_value is not None
            and pattern.fullmatch(str(field_value)) is not None
        )
    if modifier == "contains":
        try:
            pattern = re.compile(glob, flags)
        except re.error as exc:
            raise RuleError(f"invalid pattern {text!r}: {exc}") from exc
        return lambda present, field_value: (
            present
            and field_value is not None
            and pattern.search(str(field_value)) is not None
        )
    if modifier == "startswith":
        try:
            pattern = re.compile(glob, flags)
        except re.error as exc:
            raise RuleError(f"invalid pattern {text!r}: {exc}") from exc
        return lambda present, field_value: (
            present
            and field_value is not None
            and pattern.match(str(field_value)) is not None
        )
    if modifier == "endswith":
        try:
            pattern = re.compile(glob + r"\Z", flags)
        except re.error as exc:
            raise RuleError(f"invalid pattern {text!r}: {exc}") from exc
        return lambda present, field_value: (
            present
            and field_value is not None
            and pattern.search(str(field_value)) is not None
        )
    raise RuleError(f"unknown modifier: {modifier}")


def _compile_condition_entry(key, expected):
    field, modifier, match_all = _parse_key(key)
    values = expected if isinstance(expected, list) else [expected]
    matchers = [_compile_value(value, modifier) for value in values]
    combine = all if match_all else any

    def evaluate(event):
        present = field in event
        field_value = event.get(field)
        return combine(matcher(present, field_value) for matcher in matchers)

    return evaluate


def compile_selection(selection):
    if isinstance(selection, list):
        alternatives = [compile_selection(item) for item in selection]

        def evaluate_list(event):
            return any(alternative(event) for alternative in alternatives)

        return evaluate_list

    if isinstance(selection, dict):
        entries = [
            _compile_condition_entry(key, value)
            for key, value in selection.items()
        ]

        def evaluate_dict(event):
            return all(entry(event) for entry in entries)

        return evaluate_dict

    raise RuleError("selection must be a dict or a list of dicts")


def compile_selections(detection):
    return {
        name: compile_selection(selection)
        for name, selection in detection.items()
        if name != "condition"
    }


def matches(selection, event):
    """Return whether *selection* matches *event* (used for simple checks)."""
    return compile_selection(selection)(event)
