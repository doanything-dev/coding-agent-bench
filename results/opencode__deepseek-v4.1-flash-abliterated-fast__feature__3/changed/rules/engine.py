import re
from collections import deque

from .errors import RuleError
from .selection import compile_selections

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _ConditionParser:
    def __init__(self, condition, selections):
        if not isinstance(condition, str):
            raise RuleError("condition must be a string")
        self.tokens = _TOKEN_RE.findall(condition)
        self.pos = 0
        self.selections = selections
        self.selection_names = list(selections.keys())

    def _peek(self):
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def _take(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error: unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("syntax error: empty condition")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise RuleError(f"syntax error near {self.tokens[self.pos]!r}")
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self._peek() is not None and self._peek().lower() == "and":
            self.pos += 1
            right = self._parse_not()
            node = ("and", node, right)
        return node

    def _parse_not(self):
        if self._peek() is not None and self._peek().lower() == "not":
            self.pos += 1
            operand = self._parse_not()
            return ("not", operand)
        return self._parse_primary()

    def _parse_primary(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error: expected selection or expression")
        if token == "(":
            self.pos += 1
            node = self._parse_or()
            closing = self._peek()
            if closing != ")":
                raise RuleError("syntax error: missing ')'")
            self.pos += 1
            return node
        if token == ")":
            raise RuleError("syntax error: unexpected ')'")

        lowered = token.lower()
        if lowered == "all":
            next_token = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            if next_token is not None and next_token.lower() == "of":
                self.pos += 2
                matched = self._parse_pattern()
                return ("atleast", len(matched), matched)
        elif token.isdigit():
            next_token = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            if next_token is not None and next_token.lower() == "of":
                self.pos += 2
                count = int(token)
                if count <= 0:
                    raise RuleError("quantifier must be a positive integer")
                matched = self._parse_pattern()
                return ("atleast", count, matched)

        if lowered in ("and", "or", "of"):
            raise RuleError(f"syntax error near {token!r}")
        if token not in self.selections:
            raise RuleError(f"unknown selection name: {token}")
        self.pos += 1
        return ("selection", token)

    def _parse_pattern(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error: expected pattern after 'of'")
        self.pos += 1
        if token.lower() == "them":
            matched = list(self.selection_names)
        elif token.endswith("*"):
            prefix = token[:-1]
            matched = [
                name for name in self.selection_names if name.startswith(prefix)
            ]
            if not matched:
                raise RuleError(f"pattern matches no selection: {token}")
        else:
            raise RuleError(f"invalid selection pattern: {token}")
        if not matched:
            raise RuleError(f"pattern matches no selection: {token}")
        return matched

    def _parse_or(self):
        node = self._parse_and()
        while self._peek() is not None and self._peek().lower() == "or":
            self.pos += 1
            right = self._parse_and()
            node = ("or", node, right)
        return node


def _compile_node(node, selections):
    kind = node[0]
    if kind == "selection":
        func = selections[node[1]]
        return func
    if kind == "not":
        operand = _compile_node(node[1], selections)

        def evaluate_not(event):
            return not operand(event)

        return evaluate_not
    if kind == "and":
        left = _compile_node(node[1], selections)
        right = _compile_node(node[2], selections)

        def evaluate_and(event):
            return left(event) and right(event)

        return evaluate_and
    if kind == "or":
        left = _compile_node(node[1], selections)
        right = _compile_node(node[2], selections)

        def evaluate_or(event):
            return left(event) or right(event)

        return evaluate_or
    if kind == "atleast":
        required = node[1]
        funcs = [selections[name] for name in node[2]]

        def evaluate_atleast(event):
            count = sum(1 for func in funcs if func(event))
            return count >= required

        return evaluate_atleast
    raise RuleError("invalid condition")


def compile_condition(condition, selections):
    if condition is None:
        raise RuleError("missing condition")
    parser = _ConditionParser(condition, selections)
    tree = parser.parse()
    return _compile_node(tree, selections)


def compile_rule(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    selections = compile_selections(detection)
    condition = compile_condition(detection["condition"], selections)
    return condition


def validate(rule):
    compile_rule(rule)


def match(rule, event):
    condition = compile_rule(rule)
    return bool(condition(event))


def run(rule, events):
    condition = compile_rule(rule)
    title = rule["title"]
    threshold = rule.get("threshold")

    if not threshold:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if condition(event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []

    for event in events:
        if not condition(event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = groups.setdefault(key, deque())

        while window and ts - window[0] > seconds:
            window.popleft()
        window.append(ts)

        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()

    return alerts
