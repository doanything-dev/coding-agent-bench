"""Rule validation, condition evaluation, and alert generation."""

import re
from collections import deque

from .errors import RuleError
from .selection import compile_selection


_TOKEN_RE = re.compile(r"\s*(?:(?P<open>\()|(?P<close>\))|(?P<word>[^\s()]+))")


class _ConditionParser:
    def __init__(self, condition, selection_names):
        self.selection_names = selection_names
        self.tokens = self._tokenize(condition)
        self.position = 0

    @staticmethod
    def _tokenize(condition):
        if not isinstance(condition, str):
            raise RuleError("condition must be a string")
        tokens = []
        position = 0
        while position < len(condition):
            token = _TOKEN_RE.match(condition, position)
            if token is None:
                raise RuleError("condition has a syntax error")
            position = token.end()
            if token.lastgroup is not None:
                tokens.append(token.group(token.lastgroup))
            elif token.group().strip():
                raise RuleError("condition has a syntax error")
        return tokens

    def parse(self):
        if not self.tokens:
            raise RuleError("condition has a syntax error")
        expression = self._parse_or()
        if self.position != len(self.tokens):
            raise RuleError("condition has a syntax error")
        return expression

    def _peek(self):
        if self.position < len(self.tokens):
            return self.tokens[self.position]
        return None

    def _take(self):
        token = self._peek()
        self.position += 1
        return token

    def _accept_operator(self, operator):
        token = self._peek()
        if token is not None and token.lower() == operator:
            self.position += 1
            return True
        return False

    def _parse_or(self):
        nodes = [self._parse_and()]
        while self._accept_operator("or"):
            nodes.append(self._parse_and())
        if len(nodes) == 1:
            return nodes[0]
        return ("or", nodes)

    def _parse_and(self):
        nodes = [self._parse_not()]
        while self._accept_operator("and"):
            nodes.append(self._parse_not())
        if len(nodes) == 1:
            return nodes[0]
        return ("and", nodes)

    def _parse_not(self):
        if self._accept_operator("not"):
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        if self._peek() == "(":
            self._take()
            expression = self._parse_or()
            if self._peek() != ")":
                raise RuleError("condition has a syntax error")
            self._take()
            return expression

        token = self._peek()
        if token is None or token == ")":
            raise RuleError("condition has a syntax error")
        if token.lower() == "all" or (token.isascii() and token.isdigit()):
            return self._parse_quantifier()

        name = self._take()
        if name in self.selection_names:
            return ("selection", name)
        if name.lower() in {"and", "or", "of", "not", "them"}:
            raise RuleError("condition has a syntax error")
        raise RuleError(f"unknown selection name: {name}")

    def _parse_quantifier(self):
        token = self._take()
        if token.lower() == "all":
            count = None
        else:
            try:
                count = int(token)
            except ValueError as exc:
                raise RuleError("invalid condition quantifier") from exc
            if count <= 0:
                raise RuleError("condition quantifier must be positive")
        if not self._accept_operator("of"):
            raise RuleError("condition has a syntax error")

        pattern = self._take() if self._peek() is not None else None
        if pattern is None or pattern in {"(", ")"}:
            raise RuleError("condition has a syntax error")
        if pattern.lower() == "them":
            names = set(self.selection_names)
        elif pattern.endswith("*") and len(pattern) > 1 and "*" not in pattern[:-1]:
            names = {name for name in self.selection_names if name.startswith(pattern[:-1])}
        else:
            raise RuleError(f"invalid selection pattern: {pattern}")
        if not names:
            raise RuleError(f"selection pattern matches no selections: {pattern}")
        return ("count", count, names)


def _compile_condition(condition, selection_names):
    return _ConditionParser(condition, selection_names).parse()


def _compile_rule(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dictionary")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("detection must be a dictionary")
    if "condition" not in detection:
        raise RuleError("missing condition")

    selection_names = {name for name in detection if name != "condition"}
    predicates = {
        name: compile_selection(selection)
        for name, selection in detection.items()
        if name != "condition"
    }
    expression = _compile_condition(detection["condition"], selection_names)
    return predicates, expression


def validate(rule):
    """Validate a rule, raising RuleError if it is malformed."""
    _compile_rule(rule)


def _evaluate(expression, predicates, event):
    kind = expression[0]
    if kind == "selection":
        return predicates[expression[1]](event)
    if kind == "not":
        return not _evaluate(expression[1], predicates, event)
    if kind == "and":
        return all(_evaluate(node, predicates, event) for node in expression[1])
    if kind == "or":
        return any(_evaluate(node, predicates, event) for node in expression[1])

    _, required, names = expression
    matched = sum(
        predicates[name](event)
        for name in names
    )
    return matched >= (len(names) if required is None else required)


def match(rule, event):
    """Return whether an event matches a rule, ignoring any threshold."""
    predicates, expression = _compile_rule(rule)
    return _evaluate(expression, predicates, event)


def _validate_threshold(threshold):
    try:
        count = threshold["count"]
        seconds = threshold["seconds"]
        by = threshold["by"]
    except (KeyError, TypeError) as exc:
        raise RuleError("threshold requires count, seconds, and by") from exc
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise RuleError("threshold count must be a positive integer")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
        raise RuleError("threshold seconds must be a non-negative integer")
    if not isinstance(by, str):
        raise RuleError("threshold by must be a field name")


def _run_threshold(rule, events, predicates, expression):
    threshold = rule["threshold"]
    _validate_threshold(threshold)
    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    title = rule["title"]
    groups = {}
    alerts = []
    for event in events:
        if not _evaluate(expression, predicates, event):
            continue
        if by not in event:
            continue
        key = event[by]
        # Only field comparisons coerce values to strings; grouping preserves
        # the event's key, and the alert retains that original value.
        window = groups.get(key)
        if window is None:
            window = groups[key] = deque()
        window.append(event)
        while window and event["ts"] - window[0]["ts"] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": event["ts"], "key": key})
            window.clear()
    return alerts


def run(rule, events):
    """Return alerts for matching events, applying the optional threshold."""
    predicates, expression = _compile_rule(rule)
    if "threshold" not in rule:
        title = rule["title"]
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if _evaluate(expression, predicates, event)
        ]
    return _run_threshold(rule, events, predicates, expression)
