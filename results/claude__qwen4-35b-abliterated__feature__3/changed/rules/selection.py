import re

from .errors import RuleError

_MODIFIERS = ("contains", "startswith", "endswith", "re")


def compile_selection(selection):
    """Compile a selection (dict or list of dicts) into a predicate on an event."""
    if isinstance(selection, dict):
        preds = [_compile_criterion(key, value) for key, value in selection.items()]
        if not preds:
            return lambda event: True
        return lambda event: all(p(event) for p in preds)
    if isinstance(selection, list):
        preds = [compile_selection(item) for item in selection]
        if not preds:
            return lambda event: False
        return lambda event: any(p(event) for p in preds)
    raise RuleError("selection must be a dict or a list of dicts")


def _compile_criterion(key, value):
    if not isinstance(key, str) or not key:
        raise RuleError("invalid selection key: %r" % (key,))
    parts = key.split("|")
    field = parts[0]
    if not field:
        raise RuleError("invalid selection key: %r" % (key,))
    modifier = None
    all_flag = False
    for part in parts[1:]:
        if part == "all":
            if all_flag:
                raise RuleError("invalid selection key: %r" % (key,))
            all_flag = True
        elif part in _MODIFIERS:
            if modifier is not None:
                raise RuleError("invalid selection key: %r" % (key,))
            modifier = part
        else:
            raise RuleError("unknown modifier: %r" % (part,))
    values = value if isinstance(value, list) else [value]
    preds = [_compile_value(field, modifier, v) for v in values]
    if all_flag:
        return lambda event: all(p(event) for p in preds)
    return lambda event: any(p(event) for p in preds)


def _compile_value(field, modifier, value):
    if value is None:
        # None matches when the field is missing or is None in the event.
        return lambda event: event.get(field) is None
    if not isinstance(value, str):
        value = str(value)
    if modifier == "re":
        try:
            pattern = re.compile(value)
        except re.error as exc:
            raise RuleError("invalid regular expression %r: %s" % (value, exc))

        def pred(event):
            raw = event.get(field)
            return raw is not None and pattern.search(str(raw)) is not None

        return pred

    flags = re.IGNORECASE | re.DOTALL
    glob = _glob_to_regex(value)
    if modifier is None:
        regex = re.compile(glob, flags)

        def pred(event):
            raw = event.get(field)
            return raw is not None and regex.fullmatch(str(raw)) is not None

    elif modifier == "contains":
        regex = re.compile(glob, flags)

        def pred(event):
            raw = event.get(field)
            return raw is not None and regex.search(str(raw)) is not None

    elif modifier == "startswith":
        regex = re.compile("^" + glob, flags)

        def pred(event):
            raw = event.get(field)
            return raw is not None and regex.match(str(raw)) is not None

    else:  # endswith
        regex = re.compile(glob + "$", flags)

        def pred(event):
            raw = event.get(field)
            return raw is not None and regex.search(str(raw)) is not None

    return pred


def _glob_to_regex(text):
    # '*' matches any number of characters (including none); everything else
    # is literal. There is no escape for '*'.
    return ".*".join(re.escape(part) for part in text.split("*"))