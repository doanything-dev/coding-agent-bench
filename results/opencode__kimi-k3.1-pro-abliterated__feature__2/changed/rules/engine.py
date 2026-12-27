from collections import deque

from .errors import RuleError
from .selection import matches, validate_selection


def _tokens(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
    if not tokens:
        raise RuleError("condition is empty")
    return tokens


class _ConditionParser:
    def __init__(self, tokens, selections):
        self.tokens = tokens
        self.selections = selections
        self.position = 0

    def peek(self):
        if self.position < len(self.tokens):
            return self.tokens[self.position]
        return None

    def take(self):
        token = self.peek()
        if token is not None:
            self.position += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise RuleError("condition syntax error near: " + self.peek())
        return node

    def parse_or(self):
        nodes = [self.parse_and()]
        while (self.peek() or "").lower() == "or":
            self.take()
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def parse_and(self):
        nodes = [self.parse_not()]
        while (self.peek() or "").lower() == "and":
            self.take()
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_not(self):
        if (self.peek() or "").lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.take()
        if token is None:
            raise RuleError("condition syntax error: unexpected end")
        if token == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise RuleError("condition syntax error: missing closing parenthesis")
            return node
        if token == ")":
            raise RuleError("condition syntax error: unexpected closing parenthesis")

        lowered = token.lower()
        if lowered in ("and", "or"):
            raise RuleError("condition syntax error near: " + token)
        if lowered == "all" or token.isdecimal():
            following = self.take()
            if (following or "").lower() != "of":
                raise RuleError("condition syntax error near: " + token)
            return self.parse_quantifier(token, self.take())

        if token not in self.selections:
            raise RuleError("unknown selection name: " + token)
        return ("selection", token)

    def parse_quantifier(self, amount, pattern):
        if pattern is None:
            raise RuleError("condition syntax error: missing selection pattern")
        if amount.lower() == "all":
            count = None
        else:
            count = int(amount)
            if count <= 0:
                raise RuleError("selection count must be positive")

        if pattern.lower() == "them":
            names = list(self.selections)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [name for name in self.selections if name.startswith(prefix)]
        else:
            raise RuleError("invalid selection pattern: " + pattern)
        if not names:
            raise RuleError("selection pattern matches no selections: " + pattern)
        return ("count", len(names) if count is None else count, names)


def _compile_condition(detection):
    selections = {name: value for name, value in detection.items() if name != "condition"}
    for selection in selections.values():
        validate_selection(selection)
    parser = _ConditionParser(_tokens(detection["condition"]), selections)
    return parser.parse()


def _evaluate(node, detection, event):
    kind = node[0]
    if kind == "selection":
        return matches(detection[node[1]], event)
    if kind == "not":
        return not _evaluate(node[1], detection, event)
    if kind == "and":
        return all(_evaluate(child, detection, event) for child in node[1])
    if kind == "or":
        return any(_evaluate(child, detection, event) for child in node[1])

    _, count, names = node
    return sum(matches(detection[name], event) for name in names) >= count


def _validate_threshold(rule):
    threshold = rule.get("threshold")
    if threshold is None:
        return None
    if not isinstance(threshold, dict):
        raise RuleError("threshold must be a dict")
    count = threshold.get("count")
    seconds = threshold.get("seconds")
    by = threshold.get("by")
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise RuleError("threshold count must be a positive integer")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
        raise RuleError("threshold seconds must be a non-negative integer")
    if not isinstance(by, str):
        raise RuleError("threshold by must be a field name")
    return threshold


def _compile_rule(rule):
    if "condition" not in rule.get("detection", {}):
        raise RuleError("missing condition")
    detection = rule["detection"]
    condition = _compile_condition(detection)
    threshold = _validate_threshold(rule)
    return condition, threshold


def validate(rule):
    _compile_rule(rule)


def match(rule, event):
    condition, _ = _compile_rule(rule)
    return _evaluate(condition, rule["detection"], event)


def run(rule, events):
    condition, threshold = _compile_rule(rule)
    detection = rule["detection"]

    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _evaluate(condition, detection, event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []
    for event in events:
        if not _evaluate(condition, detection, event) or by not in event:
            continue
        key = event[by]
        timestamps = groups.setdefault(key, deque())
        timestamps.append(event["ts"])
        while event["ts"] - timestamps[0] > seconds:
            timestamps.popleft()
        if len(timestamps) == count:
            alerts.append({"title": rule["title"], "ts": event["ts"], "key": key})
            timestamps.clear()
    return alerts
