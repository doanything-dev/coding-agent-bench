import re

from .errors import RuleError
from .selection import matches, validate_selection

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("invalid condition")
    return _TOKEN_RE.findall(condition)


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = selection_names

    def peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise RuleError("unexpected token in condition: %s" % self.peek())
        return node

    def parse_or(self):
        nodes = [self.parse_and()]
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def parse_and(self):
        nodes = [self.parse_not()]
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_not(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def _resolve_pattern(self, pattern):
        if pattern.lower() == "them":
            names = list(self.selection_names)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [n for n in self.selection_names if n.startswith(prefix)]
        elif pattern in self.selection_names:
            names = [pattern]
        else:
            raise RuleError("unknown selection name: %s" % pattern)
        if not names:
            raise RuleError("pattern matches no selection: %s" % pattern)
        return names

    def parse_primary(self):
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise RuleError("expected ')' in condition")
            return node
        if tok == ")":
            raise RuleError("unexpected ')' in condition")

        nxt = self.peek()
        if nxt is not None and nxt.lower() == "of":
            if tok.isdigit():
                self.take()  # consume "of"
                n = int(tok)
                if n < 1:
                    raise RuleError("threshold count must be positive")
                pattern = self.take()
                names = self._resolve_pattern(pattern)
                return ("atleast", n, names)
            if tok.lower() == "all":
                self.take()  # consume "of"
                pattern = self.take()
                names = self._resolve_pattern(pattern)
                return ("all", names)

        if tok in self.selection_names:
            return ("sel", tok)
        raise RuleError("unknown selection name: %s" % tok)


def _evaluate(node, detection, event):
    kind = node[0]
    if kind == "sel":
        return matches(detection[node[1]], event)
    if kind == "not":
        return not _evaluate(node[1], detection, event)
    if kind == "and":
        return all(_evaluate(child, detection, event) for child in node[1])
    if kind == "or":
        return any(_evaluate(child, detection, event) for child in node[1])
    if kind == "atleast":
        n, names = node[1], node[2]
        count = sum(1 for name in names if matches(detection[name], event))
        return count >= n
    if kind == "all":
        return all(matches(detection[name], event) for name in node[1])
    raise RuleError("invalid condition")


def _compile(rule):
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")

    for name, selection in detection.items():
        if name == "condition":
            continue
        validate_selection(selection)

    selection_names = [name for name in detection if name != "condition"]
    condition = detection["condition"]
    tokens = _tokenize(condition)
    if not tokens:
        raise RuleError("empty condition")
    ast = _Parser(tokens, selection_names).parse()
    return detection, ast


def validate(rule):
    _compile(rule)


def match(rule, event):
    detection, ast = _compile(rule)
    return _evaluate(ast, detection, event)


def _run_threshold(rule, events, detection, ast, threshold):
    title = rule["title"]
    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []
    for event in events:
        if not _evaluate(ast, detection, event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        times = groups.setdefault(key, [])
        while times and ts - times[0] > seconds:
            times.pop(0)
        times.append(ts)
        if len(times) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            times.clear()
    return alerts


def run(rule, events):
    detection, ast = _compile(rule)
    if "threshold" not in rule or rule["threshold"] is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _evaluate(ast, detection, event)
        ]
    return _run_threshold(rule, events, detection, ast, rule["threshold"])
