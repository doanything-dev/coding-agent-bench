import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def _parse_key(key):
    """Parse 'field', 'field|modifier', or 'field|modifier|all'."""
    if not isinstance(key, str) or not key:
        raise RuleError("invalid selection key %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError("invalid selection key %r" % (key,))
    modifier = None
    match_all = False
    rest = parts[1:]
    if rest == ["all"]:
        match_all = True
        rest = []
    if not rest:
        pass
    elif len(rest) == 1:
        modifier = rest[0]
        if modifier not in _MODIFIERS:
            raise RuleError("unknown modifier %r" % (modifier,))
    elif len(rest) == 2 and rest[1] == "all":
        modifier = rest[0]
        if modifier not in _MODIFIERS:
            raise RuleError("unknown modifier %r" % (modifier,))
        match_all = True
    else:
        unknown = [p for p in rest if p not in _MODIFIERS and p != "all"]
        if unknown:
            raise RuleError("unknown modifier %r" % (unknown[0],))
        raise RuleError("invalid selection key %r" % (key,))
    return field, modifier, match_all


def _compile_value(value, modifier, case_sensitive):
    """Return a predicate taking a str-or-None event field value."""
    if value is None:
        return lambda field_val: field_val is None

    text = str(value)

    if modifier == "re":
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(text, flags)
        except re.error as exc:
            raise RuleError("invalid regular expression %r: %s" % (text, exc))
        return lambda field_val: (
            field_val is not None and pattern.search(field_val) is not None
        )

    value_str = text if case_sensitive else text.lower()

    if modifier is None and "*" not in value_str:
        if case_sensitive:
            return lambda field_val: field_val is not None and field_val == value_str
        return lambda field_val: (
            field_val is not None and field_val.lower() == value_str
        )

    if "*" in value_str:
        pieces = value_str.split("*")
        body = ".*".join(re.escape(p) for p in pieces)
        if modifier is None:
            regex = "^" + body + r"\Z"
        elif modifier == "contains":
            regex = body
        elif modifier == "startswith":
            regex = "^" + body
        elif modifier == "endswith":
            regex = body + r"\Z"
        else:
            raise RuleError("unknown modifier %r" % (modifier,))
        flags = 0 if case_sensitive else re.DOTALL
        compiled = re.compile(regex, flags)
        if case_sensitive:
            return lambda field_val: (
                field_val is not None and compiled.search(field_val) is not None
            )
        return lambda field_val: (
            field_val is not None
            and compiled.search(field_val.lower()) is not None
        )

    if modifier == "contains":
        if case_sensitive:
            return lambda field_val: field_val is not None and value_str in field_val
        return lambda field_val: (
            field_val is not None and value_str in field_val.lower()
        )
    if modifier == "startswith":
        if case_sensitive:
            return lambda field_val: (
                field_val is not None and field_val.startswith(value_str)
            )
        return lambda field_val: (
            field_val is not None and field_val.lower().startswith(value_str)
        )
    if modifier == "endswith":
        if case_sensitive:
            return lambda field_val: (
                field_val is not None and field_val.endswith(value_str)
            )
        return lambda field_val: (
            field_val is not None and field_val.lower().endswith(value_str)
        )
    raise RuleError("unknown modifier %r" % (modifier,))


def _match_field(event, field, predicates, match_all):
    field_val = event.get(field)
    if field_val is not None:
        field_val = str(field_val)
    if match_all:
        return all(p(field_val) for p in predicates)
    return any(p(field_val) for p in predicates)


def compile_selection(selection):
    """Compile a selection into a predicate taking an event dict."""
    if isinstance(selection, dict):
        checks = []
        for key, value in selection.items():
            field, modifier, match_all = _parse_key(key)
            case_sensitive = modifier == "re"
            if isinstance(value, list):
                predicates = [
                    _compile_value(v, modifier, case_sensitive) for v in value
                ]
            else:
                predicates = [_compile_value(value, modifier, case_sensitive)]
            checks.append((field, predicates, match_all))

        def pred(event):
            for field, predicates, match_all in checks:
                if not _match_field(event, field, predicates, match_all):
                    return False
            return True

        return pred

    if isinstance(selection, list):
        subpreds = [compile_selection(item) for item in selection]
        return lambda event: any(p(event) for p in subpreds)

    raise RuleError("selection must be a dict or list of dicts")


def matches(selection, event):
    return compile_selection(selection)(event)
