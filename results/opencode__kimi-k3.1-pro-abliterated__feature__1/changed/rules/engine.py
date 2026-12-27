from .errors import RuleError
from .selection import compile_selection


def _tokens(condition):
    tokens = []
    position = 0
    while position < len(condition):
        if condition[position].isspace():
            position += 1
        elif condition[position] in "()":
            tokens.append(condition[position])
            position += 1
        else:
            end = position
            while end < len(condition) and not condition[end].isspace() and condition[end] not in "()":
                end += 1
            tokens.append(condition[position:end])
            position = end
    return tokens


def _compile_condition(condition, selections):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _tokens(condition)
    if not tokens:
        raise RuleError("empty condition")

    def parse_or():
        left = parse_and()
        while _accept("or"):
            right = parse_and()
            left = (lambda a, b: lambda event: a(event) or b(event))(left, right)
        return left

    def parse_and():
        left = parse_not()
        while _accept("and"):
            right = parse_not()
            left = (lambda a, b: lambda event: a(event) and b(event))(left, right)
        return left

    def parse_not():
        if _accept("not"):
            operand = parse_not()
            return lambda event: not operand(event)
        return parse_atom()

    def parse_atom():
        if _accept("("):
            result = parse_or()
            if not _accept(")"):
                raise RuleError("expected closing parenthesis")
            return result
        if not tokens:
            raise RuleError("expected selection")
        token = tokens.pop(0)
        if token in (")", "and", "or", "not", "of"):
            raise RuleError("unexpected token: " + token)
        if token.isdigit() or token.lower() == "all":
            if token.isdigit() and int(token) <= 0:
                raise RuleError("selection count must be positive")
            if not _accept("of") or not tokens:
                raise RuleError("invalid selection quantifier")
            pattern = tokens.pop(0)
            if pattern == "them":
                names = list(selections)
            elif pattern.endswith("*"):
                prefix = pattern[:-1]
                names = [name for name in selections if name.startswith(prefix)]
            else:
                raise RuleError("invalid selection pattern")
            if not names:
                raise RuleError("selection pattern matches no selections")
            tests = [selections[name] for name in names]
            if token.lower() == "all":
                return lambda event: all(test(event) for test in tests)
            count = int(token)
            return lambda event: sum(test(event) for test in tests) >= count
        if token not in selections:
            raise RuleError("unknown selection: " + token)
        return selections[token]

    def _accept(token):
        if tokens and tokens[0].lower() == token:
            tokens.pop(0)
            return True
        return False

    result = parse_or()
    if tokens:
        raise RuleError("unexpected token: " + tokens[0])
    return result


def _compile(rule):
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        raise RuleError("detection must be a dict")
    if "condition" not in detection:
        raise RuleError("missing condition")
    selections = {}
    for name, selection in detection.items():
        if name != "condition":
            selections[name] = compile_selection(selection)
    return _compile_condition(detection["condition"], selections)


def validate(rule):
    _compile(rule)


def match(rule, event):
    return _compile(rule)(event)


def run(rule, events):
    condition = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [{"title": rule["title"], "ts": event["ts"]} for event in events if condition(event)]

    groups = {}
    alerts = []
    for event in events:
        if not condition(event) or "by" not in threshold or threshold["by"] not in event:
            continue
        key = event[threshold["by"]]
        if key is None:
            continue
        group = groups.setdefault(key, [])
        group.append(event["ts"])
        while group and group[-1] - group[0] > threshold["seconds"]:
            group.pop(0)
        if len(group) >= threshold["count"]:
            alerts.append({"title": rule["title"], "ts": event["ts"], "key": key})
            groups[key] = []
    return alerts
