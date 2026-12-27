from .errors import RuleError
from .selection import matches, validate_selection


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = []
    i = 0
    n = len(condition)
    while i < n:
        ch = condition[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        else:
            start = i
            while i < n and not condition[i].isspace() and condition[i] not in "()":
                i += 1
            tokens.append(condition[start:i])
    return tokens


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = selection_names

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _next(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error in condition")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("syntax error in condition")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("syntax error in condition")
        return node

    def _parse_or(self):
        node = self._parse_and()
        while True:
            token = self._peek()
            if token is not None and token.lower() == "or":
                self._next()
                right = self._parse_and()
                node = ("or", node, right)
            else:
                return node

    def _parse_and(self):
        node = self._parse_not()
        while True:
            token = self._peek()
            if token is not None and token.lower() == "and":
                self._next()
                right = self._parse_not()
                node = ("and", node, right)
            else:
                return node

    def _parse_not(self):
        token = self._peek()
        if token is not None and token.lower() == "not":
            self._next()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error in condition")
        if token == "(":
            self._next()
            node = self._parse_or()
            if self._peek() != ")":
                raise RuleError("syntax error in condition")
            self._next()
            return node
        if token == ")":
            raise RuleError("syntax error in condition")

        # N of PATTERN
        if token.isdigit():
            count = int(token)
            if count < 1:
                raise RuleError("invalid selection count")
            self._next()
            of_token = self._next()
            if of_token.lower() != "of":
                raise RuleError("syntax error in condition")
            names = self._parse_pattern()
            return ("atleast", count, names)

        # all of PATTERN
        if token.lower() == "all" and self.pos + 1 < len(self.tokens):
            if self.tokens[self.pos + 1].lower() == "of":
                self._next()
                self._next()
                names = self._parse_pattern()
                return ("atleast", len(names), names)

        token = self._next()
        if token not in self.selection_names:
            raise RuleError(f"unknown selection: {token}")
        return ("sel", token)

    def _parse_pattern(self):
        token = self._peek()
        if token is None or token in "()":
            raise RuleError("syntax error in condition")
        self._next()
        if token.lower() == "them":
            names = list(self.selection_names)
        elif token.endswith("*"):
            prefix = token[:-1]
            names = [n for n in self.selection_names if n.startswith(prefix)]
        elif token in self.selection_names:
            names = [token]
        else:
            names = []
        if not names:
            raise RuleError(f"pattern matches no selection: {token}")
        return names


def _compile_rule(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        raise RuleError("detection must be a dict")
    if "condition" not in detection:
        raise RuleError("missing condition")

    selections = {name: value for name, value in detection.items() if name != "condition"}
    for selection in selections.values():
        validate_selection(selection)

    tokens = _tokenize(detection["condition"])
    parser = _Parser(tokens, list(selections))
    ast = parser.parse()
    return selections, ast


def validate(rule):
    _compile_rule(rule)


def _evaluate(node, selections, event):
    kind = node[0]
    if kind == "sel":
        return matches(selections[node[1]], event)
    if kind == "not":
        return not _evaluate(node[1], selections, event)
    if kind == "and":
        return _evaluate(node[1], selections, event) and _evaluate(node[2], selections, event)
    if kind == "or":
        return _evaluate(node[1], selections, event) or _evaluate(node[2], selections, event)
    if kind == "atleast":
        count, names = node[1], node[2]
        matched = 0
        for name in names:
            if matches(selections[name], event):
                matched += 1
                if matched >= count:
                    return True
        return False
    raise RuleError("invalid condition node")


def match(rule, event):
    selections, ast = _compile_rule(rule)
    return _evaluate(ast, selections, event)


def run(rule, events):
    selections, ast = _compile_rule(rule)
    title = rule["title"]
    threshold = rule.get("threshold")

    if threshold is None:
        alerts = []
        for event in events:
            if _evaluate(ast, selections, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    windows = {}
    alerts = []
    for event in events:
        if not _evaluate(ast, selections, event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = windows.setdefault(key, [])
        cutoff = ts - seconds
        while window and window[0] < cutoff:
            window.pop(0)
        window.append(ts)
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()
    return alerts
