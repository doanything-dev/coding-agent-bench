from collections import deque

from .errors import RuleError
from .selection import matches, validate_selection


def _tokenize(text):
    if not isinstance(text, str):
        raise RuleError("condition syntax error")
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "()":
                j += 1
            tokens.append(text[i:j])
            i = j
    return tokens


class _ConditionParser:
    def __init__(self, condition, selection_names):
        self.tokens = _tokenize(condition)
        self.pos = 0
        self.selection_names = selection_names

    def _peek(self, offset=0):
        index = self.pos + offset
        if index < len(self.tokens):
            return self.tokens[index]
        return None

    def _consume(self):
        token = self._peek()
        if token is None:
            raise RuleError("condition syntax error")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("condition syntax error")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("condition syntax error")
        return node

    def _parse_or(self):
        node = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._consume()
            rhs = self._parse_and()
            node = ("or", node, rhs)
        return node

    def _parse_and(self):
        node = self._parse_not()
        while (self._peek() or "").lower() == "and":
            self._consume()
            rhs = self._parse_not()
            node = ("and", node, rhs)
        return node

    def _parse_not(self):
        if (self._peek() or "").lower() == "not":
            self._consume()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_pattern(self):
        token = self._consume()
        if token in ("(", ")"):
            raise RuleError("condition syntax error")
        if token.lower() == "them":
            if not self.selection_names:
                raise RuleError("pattern matches no selection")
            return list(self.selection_names)
        if not token.endswith("*"):
            raise RuleError("condition syntax error")
        prefix = token[:-1]
        matched = [name for name in self.selection_names if name.startswith(prefix)]
        if not matched:
            raise RuleError("pattern matches no selection")
        return matched

    def _parse_primary(self):
        token = self._peek()
        if token is None or token == ")":
            raise RuleError("condition syntax error")
        if token == "(":
            self._consume()
            node = self._parse_or()
            if self._peek() != ")":
                raise RuleError("condition syntax error")
            self._consume()
            return node

        lower = token.lower()
        next_lower = (self._peek(1) or "").lower()

        if lower == "all" and next_lower == "of":
            self._consume()
            self._consume()
            targets = self._parse_pattern()
            return ("of", len(targets), targets)

        if token.isdigit() and next_lower == "of":
            self._consume()
            self._consume()
            count = int(token)
            if count <= 0:
                raise RuleError("condition syntax error")
            targets = self._parse_pattern()
            return ("of", count, targets)

        self._consume()
        if token not in self.selection_names:
            raise RuleError("unknown selection: %s" % token)
        return ("sel", token)


def _evaluate(node, detection, event):
    kind = node[0]
    if kind == "sel":
        return matches(detection[node[1]], event)
    if kind == "not":
        return not _evaluate(node[1], detection, event)
    if kind == "and":
        return _evaluate(node[1], detection, event) and _evaluate(
            node[2], detection, event
        )
    if kind == "or":
        return _evaluate(node[1], detection, event) or _evaluate(
            node[2], detection, event
        )
    if kind == "of":
        count, targets = node[1], node[2]
        hits = 0
        for name in targets:
            if matches(detection[name], event):
                hits += 1
                if hits >= count:
                    return True
        return False
    raise RuleError("condition syntax error")  # pragma: no cover


def _prepare(rule):
    detection = rule.get("detection") if isinstance(rule, dict) else None
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    names = [key for key in detection if key != "condition"]
    for name in names:
        validate_selection(detection[name])
    parser = _ConditionParser(detection["condition"], names)
    ast = parser.parse()
    return detection, ast


def validate(rule):
    _prepare(rule)


def _matches(rule, detection, ast, event):
    return _evaluate(ast, detection, event)


def match(rule, event):
    detection, ast = _prepare(rule)
    return _matches(rule, detection, ast, event)


def run(rule, events):
    detection, ast = _prepare(rule)
    title = rule["title"]
    threshold = rule.get("threshold")
    alerts = []
    if threshold is None:
        for event in events:
            if _matches(rule, detection, ast, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by_field = threshold["by"]
    groups = {}
    for event in events:
        if not _matches(rule, detection, ast, event):
            continue
        if by_field not in event:
            continue
        key = event[by_field]
        ts = event["ts"]
        timestamps = groups.get(key)
        if timestamps is None:
            timestamps = deque()
            groups[key] = timestamps
        timestamps.append(ts)
        while timestamps and ts - timestamps[0] > seconds:
            timestamps.popleft()
        if len(timestamps) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            timestamps.clear()
    return alerts
