import re

from .errors import RuleError

MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _make_wildcard_regex(text):
    """Translate a pattern where '*' means 'any characters' into a regex."""
    body = ".*".join(re.escape(part) for part in text.split("*"))
    flags = re.IGNORECASE | re.DOTALL
    return re.compile(body, flags), re.compile("(?:" + body + r")\Z", flags)


def _compile_value(value, modifier):
    if value is None:
        return ("none",)

    text = str(value)

    if modifier == "re":
        try:
            rx = re.compile(text)
        except re.error as exc:
            raise RuleError("invalid regular expression %r: %s" % (text, exc))
        return ("re", rx)

    if "*" in text:
        try:
            rx, rx_end = _make_wildcard_regex(text)
        except re.error as exc:
            raise RuleError("invalid pattern %r: %s" % (text, exc))
        return ("wild", rx, rx_end, modifier)

    return ("lit", text.lower(), modifier)


def _compile_key(key, value):
    if not isinstance(key, str):
        raise RuleError("selection key must be a string")

    parts = key.split("|")
    field = parts[0]
    rest = parts[1:]

    all_mode = False
    if rest and rest[-1] == "all":
        all_mode = True
        rest = rest[:-1]

    if len(rest) > 1:
        raise RuleError("unknown modifier in key %r" % (key,))

    modifier = rest[0] if rest else None
    if modifier is not None and modifier not in MODIFIERS:
        raise RuleError("unknown modifier %r" % (modifier,))

    raw_values = value if isinstance(value, list) else [value]
    compiled = tuple(_compile_value(v, modifier) for v in raw_values)
    return (field, all_mode, compiled)


def _compile_dict(selection):
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")
    return tuple(_compile_key(k, v) for k, v in selection.items())


def compile_selection(selection):
    """Compile a selection into a list (OR) of clause tuples (AND)."""
    if isinstance(selection, list):
        return [_compile_dict(item) for item in selection]
    if isinstance(selection, dict):
        return [_compile_dict(selection)]
    raise RuleError("selection must be a dict or a list of dicts")


def _match_value(present, actual, compiled):
    kind = compiled[0]

    if kind == "none":
        return (not present) or actual is None

    if not present or actual is None:
        return False

    if kind == "re":
        return compiled[1].search(str(actual)) is not None

    if kind == "lit":
        expected, modifier = compiled[1], compiled[2]
        field = str(actual).lower()
        if modifier is None:
            return field == expected
        if modifier == "contains":
            return expected in field
        if modifier == "startswith":
            return field.startswith(expected)
        if modifier == "endswith":
            return field.endswith(expected)
        return False

    # wildcard
    rx, rx_end, modifier = compiled[1], compiled[2], compiled[3]
    field = str(actual)
    if modifier is None:
        return rx.fullmatch(field) is not None
    if modifier == "contains":
        return rx.search(field) is not None
    if modifier == "startswith":
        return rx.match(field) is not None
    if modifier == "endswith":
        return rx_end.search(field) is not None
    return False


def matches(compiled_selection, event):
    for clauses in compiled_selection:
        matched = True
        for field, all_mode, values in clauses:
            present = field in event
            actual = event.get(field)
            if all_mode:
                if not all(_match_value(present, actual, v) for v in values):
                    matched = False
                    break
            else:
                if not any(_match_value(present, actual, v) for v in values):
                    matched = False
                    break
        if matched:
            return True
    return False
