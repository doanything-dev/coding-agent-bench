import re

from .errors import RuleError


_MODIFIERS = {"contains", "startswith", "endswith", "re"}
_MISSING = object()


def _pattern(value, modifier):
    value = re.escape(str(value)).replace(r"\*", ".*")
    if modifier is None:
        return re.compile(r"\A" + value + r"\Z", re.IGNORECASE)
    if modifier == "contains":
        return re.compile(value, re.IGNORECASE)
    if modifier == "startswith":
        return re.compile(r"\A" + value, re.IGNORECASE)
    return re.compile(value + r"\Z", re.IGNORECASE)


def _matcher(field, modifier, value):
    if value is None:
        return lambda event: event.get(field) is None
    if modifier == "re":
        try:
            expression = re.compile(str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression: " + str(exc)) from exc
        return lambda event: field in event and event[field] is not None and expression.search(str(event[field])) is not None

    expression = _pattern(value, modifier)
    return lambda event: field in event and event[field] is not None and expression.search(str(event[field])) is not None


def compile_selection(selection):
    if isinstance(selection, list):
        alternatives = [compile_selection(item) for item in selection]
        return lambda event: any(alternative(event) for alternative in alternatives)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a dict or a list of dicts")

    tests = []
    for key, values in selection.items():
        parts = key.split("|")
        field = parts[0]
        modifier = None
        match_all = False
        if len(parts) == 2:
            if parts[1] == "all":
                match_all = True
            elif parts[1] in _MODIFIERS:
                modifier = parts[1]
            else:
                raise RuleError("unknown modifier: " + parts[1])
        elif len(parts) == 3 and parts[2] == "all" and parts[1] in _MODIFIERS:
            modifier = parts[1]
            match_all = True
        elif len(parts) != 1:
            raise RuleError("invalid field modifier: " + key)

        if not isinstance(values, list):
            values = [values]
        value_tests = [_matcher(field, modifier, value) for value in values]
        if match_all:
            tests.append(lambda event, checks=value_tests: all(check(event) for check in checks))
        else:
            tests.append(lambda event, checks=value_tests: any(check(event) for check in checks))

    return lambda event: all(test(event) for test in tests)


def matches(selection, event):
    return compile_selection(selection)(event)
